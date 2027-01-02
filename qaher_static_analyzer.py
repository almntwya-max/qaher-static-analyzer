#!/usr/bin/env python3
"""
Qaher Static Analyzer
أداة تحليل ثابت لملفات PE تجمع وظائف أساسية من:
Detect It Easy + capa + FLOSS + PE-bear + جزء من فحص Ghidra الأولي.
لا تُشغّل العينة أبداً؛ تقرأ البايتات فقط.
تعتمد على مكتبة Python القياسية فقط.
"""
import argparse, collections, datetime, hashlib, html, json, math, os, re, shutil, struct, subprocess, sys, tempfile, urllib.request, zipfile
from pathlib import Path

APP_NAME = "Qaher Static Analyzer"
VERSION = "1.2.0"

PACKER_SIGS = {b"UPX!":"UPX", b"MPRESS":"MPRESS", b"ASPack":"ASPack", b"FSG!":"FSG",
               b"PECompact":"PECompact", b"Themida":"Themida", b"VMProtect":"VMProtect",
               b"Enigma":"Enigma Protector", b"Obsidium":"Obsidium"}
SECTION_HINTS = {"upx0","upx1","upx2",".aspack",".adata",".packed",".themida",".vmp0",".vmp1",".petite",".mpress1",".mpress2"}

CAPABILITY_RULES = [
    ("تسجيل ضغطات المفاتيح / Keylogging", ["GetAsyncKeyState","GetKeyboardState","SetWindowsHookEx","GetForegroundWindow","GetWindowTextA","GetWindowTextW"]),
    ("حقن أو تعديل عملية أخرى / Process injection or tampering", ["VirtualAllocEx","WriteProcessMemory","CreateRemoteThread","NtCreateThreadEx","QueueUserAPC","SetThreadContext","SuspendThread","ResumeThread","VirtualProtect"]),
    ("الثبات عبر الريجستري / Registry persistence", ["RegCreateKeyExA","RegCreateKeyExW","RegSetValueExA","RegSetValueExW","RegOpenKeyExA","RegOpenKeyExW"]),
    ("إنشاء أو تشغيل عمليات / Process creation", ["CreateProcessA","CreateProcessW","ShellExecuteA","ShellExecuteW","WinExec","system"]),
    ("اتصال شبكي / Network communication", ["WSAStartup","socket","connect","send","recv","InternetOpenA","InternetOpenW","HttpSendRequestA","HttpSendRequestW","URLDownloadToFileA","URLDownloadToFileW"]),
    ("تحميل مكتبات ودوال ديناميكياً / Dynamic API resolution", ["LoadLibraryA","LoadLibraryW","GetProcAddress","LdrLoadDll","LdrGetProcedureAddress"]),
    ("التعامل مع الموارد المضمنة / Embedded resource handling", ["FindResourceA","FindResourceW","LoadResource","LockResource","SizeofResource"]),
    ("نسخ أو إنشاء ملفات / File creation or copying", ["CreateFileA","CreateFileW","CopyFileA","CopyFileW","WriteFile","MoveFileA","MoveFileW"]),
    ("منع النسخ المتعددة بـMutex / Single-instance mutex", ["CreateMutexA","CreateMutexW","OpenMutexA","OpenMutexW"]),
    ("تعداد العمليات أو الخيوط / Process or thread enumeration", ["CreateToolhelp32Snapshot","Process32First","Process32Next","Thread32First","Thread32Next","OpenProcess","OpenThread"]),
    ("خدمات Windows / Windows service interaction", ["OpenSCManagerA","OpenSCManagerW","CreateServiceA","CreateServiceW","StartServiceA","StartServiceW"]),
    ("تشفير أو فك تشفير / Cryptography", ["CryptEncrypt","CryptDecrypt","CryptAcquireContextA","CryptAcquireContextW","BCryptEncrypt","BCryptDecrypt"]),
]

STRING_RULES = [
    ("مسار أو مفتاح Winlogon/GINA", re.compile(r"winlogon|ginadll|msgina", re.I)),
    ("ثبات AppInit_DLLs", re.compile(r"AppInit_DLLs", re.I)),
    ("مفتاح تشغيل تلقائي Run", re.compile(r"CurrentVersion\\Run", re.I)),
    ("أمر Shell أو PowerShell", re.compile(r"cmd\.exe|command\.com|powershell|rundll32|regsvr32", re.I)),
    ("رابط أو عنوان شبكي", re.compile(r"https?://|www\.|\b\d{1,3}(?:\.\d{1,3}){3}\b", re.I)),
    ("برنامج بريد مستهدف", re.compile(r"outlook\.exe|thebat\.exe|msimn\.exe|thunderbird\.exe", re.I)),
    ("مسار System32", re.compile(r"system32", re.I)),
    ("اسم DLL أو EXE مضمن في النصوص", re.compile(r"\.(?:dll|exe|sys|ini)\b", re.I)),
]


LIBRARY_EXPLANATIONS = {
    "kernel32.dll": "مكتبة Windows الأساسية للعمليات والخيوط والذاكرة والملفات والوقت وتحميل المكتبات.",
    "advapi32.dll": "مكتبة الريجستري والخدمات والحسابات والصلاحيات والأمان في Windows.",
    "msvcrt.dll": "مكتبة تشغيل لغة C للنصوص والذاكرة والحسابات والدوال القياسية.",
    "user32.dll": "مكتبة النوافذ والأزرار والقوائم ولوحة المفاتيح والفأرة ورسائل الواجهة.",
    "gdi32.dll": "مكتبة الرسم والألوان والخطوط والصور داخل نوافذ Windows.",
    "comctl32.dll": "مكتبة عناصر التحكم الحديثة مثل القوائم والأيقونات وأشرطة الأدوات.",
    "comdlg32.dll": "مكتبة نوافذ فتح وحفظ الملفات والحوارات المشتركة.",
    "shell32.dll": "مكتبة واجهة Windows shell لفتح الملفات والمجلدات وأيقونة الإشعارات.",
    "ole32.dll": "مكتبة COM لربط مكونات Windows واستدعاء خدماتها.",
    "oleaut32.dll": "مكتبة OLE Automation للتعامل مع مكونات COM وأنواع البيانات.",
    "wsock32.dll": "مكتبة شبكة Windows القديمة للاتصالات عبر sockets.",
    "ws2_32.dll": "مكتبة شبكة Windows الحديثة للاتصالات عبر sockets.",
    "wininet.dll": "مكتبة الاتصال بالإنترنت عبر HTTP وFTP وإعدادات المتصفح والوكيل.",
    "winhttp.dll": "مكتبة طلبات HTTP وHTTPS للبرامج.",
    "urlmon.dll": "مكتبة تنزيل الملفات والتعامل مع الروابط في Windows.",
    "version.dll": "مكتبة قراءة معلومات إصدار الملفات وناشرها.",
    "winmm.dll": "مكتبة الوسائط والمؤقتات والصوت في Windows.",
    "mpr.dll": "مكتبة الاتصال بموارد الشبكة والمجلدات المشتركة.",
    "psapi.dll": "مكتبة معلومات العمليات والوحدات المحملة واستهلاك الذاكرة.",
    "userenv.dll": "مكتبة ملف تعريف المستخدم ومتغيرات البيئة.",
    "uxtheme.dll": "مكتبة مظهر وثيمات نوافذ Windows.",
    "icmp.dll": "مكتبة رسائل ICMP مثل اختبار الوصول Ping.",
    "mscoree.dll": "مكتبة تشغيل .NET CLR؛ ظهور اسمها في النصوص وحده لا يثبت أن التطبيق .NET.",
    "ntdll.dll": "مكتبة نظام منخفضة المستوى يستخدمها Windows داخلياً للعمليات والذاكرة والملفات.",
    "crypt32.dll": "مكتبة الشهادات الرقمية والتوقيع والتشفير في Windows.",
    "bcrypt.dll": "مكتبة التشفير والبصمات الحديثة في Windows.",
    "wintrust.dll": "مكتبة التحقق من التوقيع الرقمي للملفات.",
    "setupapi.dll": "مكتبة تثبيت الأجهزة والتعريفات ومكونات Windows.",
    "cfgmgr32.dll": "مكتبة إدارة الأجهزة والتعريفات.",
    "iphlpapi.dll": "مكتبة معلومات الشبكة والعناوين والواجهات.",
    "dnsapi.dll": "مكتبة استعلامات DNS.",
    "netapi32.dll": "مكتبة إدارة الشبكة والحسابات والخدمات والمشاركات.",
    "secur32.dll": "مكتبة المصادقة والأمان وبروتوكولات تسجيل الدخول.",
    "rpcrt4.dll": "مكتبة استدعاء الإجراءات عن بعد RPC بين العمليات والخدمات.",
}

FUNCTION_EXPLANATIONS = {
    "VirtualProtect":"تغيّر صلاحيات منطقة ذاكرة، مثل جعلها قابلة للكتابة أو التنفيذ.",
    "VirtualAlloc":"تحجز ذاكرة داخل العملية الحالية.",
    "VirtualAllocEx":"تحجز ذاكرة داخل عملية أخرى، وتظهر في الحقن وأدوات إدارة العمليات.",
    "VirtualFree":"تحرر ذاكرة محجوزة داخل العملية الحالية.",
    "VirtualFreeEx":"تحرر ذاكرة داخل عملية أخرى.",
    "WriteProcessMemory":"تكتب بيانات أو كوداً في ذاكرة عملية أخرى.",
    "ReadProcessMemory":"تقرأ بيانات من ذاكرة عملية أخرى.",
    "OpenProcess":"تفتح مقبضاً لعملية أخرى للتحكم فيها أو قراءة معلوماتها.",
    "OpenThread":"تفتح مقبضاً لخيط معين للتحكم فيه.",
    "SuspendThread":"توقف خيطاً مؤقتاً.",
    "ResumeThread":"تعيد تشغيل خيط كان موقوفاً.",
    "CreateRemoteThread":"تنشئ خيطاً داخل عملية أخرى، وهي علامة حقن قوية إذا اقترنت بكتابة الذاكرة.",
    "CreateThread":"تنشئ خيط تنفيذ جديداً داخل العملية.",
    "TerminateProcess":"تنهي عملية بالقوة.",
    "TerminateThread":"تنهي خيطاً بالقوة.",
    "CreateToolhelp32Snapshot":"تأخذ لقطة من العمليات أو الخيوط أو الوحدات الشغالة.",
    "Process32First":"تبدأ تعداد العمليات من اللقطة.",
    "Process32FirstW":"تبدأ تعداد العمليات من اللقطة.",
    "Process32Next":"تنتقل للعملية التالية أثناء التعداد.",
    "Process32NextW":"تنتقل للعملية التالية أثناء التعداد.",
    "Thread32First":"تبدأ تعداد الخيوط من اللقطة.",
    "Thread32Next":"تنتقل للخيط التالي أثناء التعداد.",
    "GetCurrentProcessId":"ترجع رقم العملية الحالية.",
    "GetCurrentThreadId":"ترجع رقم الخيط الحالي.",
    "GetCurrentProcess":"ترجع مقبض العملية الحالية.",
    "GetCurrentThread":"ترجع مقبض الخيط الحالي.",
    "GetModuleHandleA":"ترجع مقبض مكتبة أو ملف محمل في العملية.",
    "GetModuleHandleW":"ترجع مقبض مكتبة أو ملف محمل في العملية.",
    "GetModuleFileNameA":"ترجع مسار الملف أو المكتبة المحملة.",
    "GetModuleFileNameW":"ترجع مسار الملف أو المكتبة المحملة.",
    "LoadLibraryA":"تحمّل مكتبة DLL وقت التشغيل.",
    "LoadLibraryW":"تحمّل مكتبة DLL وقت التشغيل.",
    "LoadLibraryExW":"تحمّل مكتبة DLL بخيارات إضافية وقت التشغيل.",
    "GetProcAddress":"تجيب عنوان دالة داخل مكتبة محملة لاستدعائها ديناميكياً.",
    "FreeLibrary":"تفرّغ مكتبة محملة من الذاكرة.",
    "CreateFileA":"تفتح ملفاً أو جهازاً أو تنشئ ملفاً جديداً.",
    "CreateFileW":"تفتح ملفاً أو جهازاً أو تنشئ ملفاً جديداً.",
    "ReadFile":"تقرأ بيانات من ملف أو جهاز.",
    "WriteFile":"تكتب بيانات في ملف أو جهاز.",
    "CopyFileA":"تنسخ ملفاً إلى مسار آخر.",
    "CopyFileW":"تنسخ ملفاً إلى مسار آخر.",
    "MoveFileW":"تنقل ملفاً أو تعيد تسميته.",
    "DeleteFileW":"تحذف ملفاً.",
    "CreateDirectoryW":"تنشئ مجلداً.",
    "RemoveDirectoryW":"تحذف مجلداً فارغاً.",
    "GetSystemDirectoryA":"ترجع مسار مجلد نظام Windows.",
    "GetSystemDirectoryW":"ترجع مسار مجلد نظام Windows.",
    "GetWindowsDirectoryW":"ترجع مسار مجلد Windows.",
    "GetTempPathW":"ترجع مسار مجلد الملفات المؤقتة.",
    "GetTempFileNameW":"تنشئ اسم ملف مؤقت فريداً.",
    "FindFirstFileW":"تبدأ البحث عن ملفات مطابقة لنمط.",
    "FindNextFileW":"تكمل البحث عن الملف التالي.",
    "FindClose":"تقفل مقبض بحث الملفات.",
    "GetFileAttributesW":"تقرأ خصائص ملف مثل مخفي أو للقراءة فقط.",
    "SetFileAttributesW":"تغيّر خصائص ملف.",
    "GetFileSize":"ترجع حجم ملف مفتوح.",
    "CreateProcessA":"تنشئ عملية أو تشغّل برنامجاً جديداً.",
    "CreateProcessW":"تنشئ عملية أو تشغّل برنامجاً جديداً.",
    "ShellExecuteA":"تفتح ملفاً أو برنامجاً أو رابطاً عبر Windows shell.",
    "ShellExecuteW":"تفتح ملفاً أو برنامجاً أو رابطاً عبر Windows shell.",
    "ShellExecuteExW":"تفتح ملفاً أو برنامجاً بخيارات موسعة عبر Windows shell.",
    "WinExec":"تشغّل برنامجاً، وهي دالة قديمة.",
    "WaitForSingleObject":"تنتظر انتهاء عملية أو خيط أو حدث.",
    "GetExitCodeProcess":"تقرأ رمز خروج عملية انتهت.",
    "CloseHandle":"تقفل مقبض ملف أو عملية أو خيط بعد الانتهاء منه.",
    "Sleep":"توقف الخيط الحالي مؤقتاً لمدة محددة.",
    "GetTickCount":"ترجع الوقت المنقضي منذ تشغيل Windows بالملي ثانية.",
    "QueryPerformanceCounter":"تقرأ عداداً دقيقاً لقياس الزمن.",
    "QueryPerformanceFrequency":"ترجع تردد عداد قياس الزمن الدقيق.",
    "IsDebuggerPresent":"تتحقق هل العملية تعمل تحت مصحح أخطاء Debugger.",
    "OutputDebugStringW":"ترسل رسالة تصحيح للمصحح.",
    "RegOpenKeyExA":"تفتح مفتاحاً في الريجستري.",
    "RegOpenKeyExW":"تفتح مفتاحاً في الريجستري.",
    "RegCreateKeyExA":"تنشئ مفتاح ريجستري أو تفتحه إن وجد.",
    "RegCreateKeyExW":"تنشئ مفتاح ريجستري أو تفتحه إن وجد.",
    "RegSetValueExA":"تكتب قيمة داخل مفتاح ريجستري أو تعدلها.",
    "RegSetValueExW":"تكتب قيمة داخل مفتاح ريجستري أو تعدلها.",
    "RegQueryValueExW":"تقرأ قيمة من الريجستري.",
    "RegDeleteValueW":"تحذف قيمة من الريجستري.",
    "RegDeleteKeyW":"تحذف مفتاحاً من الريجستري.",
    "RegEnumKeyExW":"تعدد مفاتيح الريجستري الفرعية.",
    "RegEnumValueW":"تعدد قيم مفتاح ريجستري.",
    "RegCloseKey":"تقفل مقبض مفتاح ريجستري.",
    "RegConnectRegistryW":"تتصل بريجستري جهاز آخر على الشبكة.",
    "OpenSCManagerA":"تفتح مدير خدمات Windows للتحكم في الخدمات.",
    "OpenSCManagerW":"تفتح مدير خدمات Windows للتحكم في الخدمات.",
    "CreateServiceA":"تنشئ خدمة Windows جديدة.",
    "CreateServiceW":"تنشئ خدمة Windows جديدة.",
    "StartServiceA":"تبدأ تشغيل خدمة Windows.",
    "StartServiceW":"تبدأ تشغيل خدمة Windows.",
    "CloseServiceHandle":"تقفل مقبض خدمة أو مدير خدمات.",
    "LockServiceDatabase":"تقفل قاعدة بيانات الخدمات أثناء تعديلها.",
    "UnlockServiceDatabase":"تفتح قفل قاعدة بيانات الخدمات.",
    "AdjustTokenPrivileges":"تفعّل أو تعطل صلاحيات خاصة في رمز وصول العملية.",
    "OpenProcessToken":"تفتح رمز صلاحيات عملية.",
    "OpenThreadToken":"تفتح رمز صلاحيات خيط.",
    "LookupPrivilegeValueW":"تبحث عن معرف صلاحية Windows باسمها.",
    "DuplicateTokenEx":"تنسخ رمز صلاحيات لاستخدامه بهوية أو مستوى آخر.",
    "CreateProcessAsUserW":"تشغّل عملية بهوية مستخدم محدد.",
    "CreateProcessWithLogonW":"تشغّل عملية ببيانات دخول مستخدم.",
    "LogonUserW":"تتحقق من دخول مستخدم وتنشئ رمز صلاحياته.",
    "GetUserNameW":"ترجع اسم المستخدم الحالي.",
    "GetComputerNameW":"ترجع اسم الجهاز.",
    "GetAsyncKeyState":"تتحقق من حالة مفتاح لوحة مفاتيح لحظياً؛ تظهر في الاختصارات ومسجلات المفاتيح.",
    "GetKeyboardState":"تقرأ حالة كل مفاتيح لوحة المفاتيح.",
    "SetKeyboardState":"تغيّر حالة مفاتيح لوحة المفاتيح برمجياً.",
    "GetKeyState":"تقرأ حالة مفتاح معين مثل Caps Lock.",
    "GetForegroundWindow":"ترجع النافذة النشطة حالياً في المقدمة.",
    "GetWindowTextA":"تقرأ عنوان نافذة أو نص عنصر تحكم.",
    "GetWindowTextW":"تقرأ عنوان نافذة أو نص عنصر تحكم.",
    "SetWindowsHookEx":"تركّب خطافاً لمراقبة رسائل أو مفاتيح أو أحداث Windows.",
    "RegisterHotKey":"تسجل اختصار لوحة مفاتيح عاماً للتطبيق.",
    "UnregisterHotKey":"تلغي اختصار لوحة مفاتيح عاماً.",
    "keybd_event":"تحاكي ضغط مفتاح أو تحريره.",
    "mouse_event":"تحاكي حركة الفأرة أو نقرها.",
    "SendInput":"ترسل إدخال لوحة مفاتيح أو فأرة محاكى.",
    "BlockInput":"تمنع إدخال لوحة المفاتيح والفأرة مؤقتاً.",
    "GetClipboardData":"تقرأ بيانات من الحافظة.",
    "SetClipboardData":"تكتب بيانات في الحافظة.",
    "OpenClipboard":"تفتح الحافظة للقراءة أو الكتابة.",
    "CloseClipboard":"تقفل الحافظة بعد استخدامها.",
    "EmptyClipboard":"تفرّغ الحافظة.",
    "WSAStartup":"تهيئ مكتبة شبكة Windows sockets.",
    "socket":"تنشئ مقبس اتصال شبكي.",
    "connect":"تتصل بخادم عبر الشبكة.",
    "send":"ترسل بيانات عبر اتصال شبكي.",
    "recv":"تستقبل بيانات عبر اتصال شبكي.",
    "InternetOpenA":"تهيئ اتصال WinINet بالإنترنت.",
    "InternetOpenW":"تهيئ اتصال WinINet بالإنترنت.",
    "InternetConnectW":"تتصل بخادم HTTP أو FTP عبر WinINet.",
    "HttpOpenRequestW":"تنشئ طلب HTTP.",
    "HttpSendRequestW":"ترسل طلب HTTP إلى الخادم.",
    "InternetReadFile":"تقرأ بيانات من اتصال إنترنت.",
    "InternetCloseHandle":"تقفل مقبض اتصال إنترنت.",
    "InternetOpenUrlW":"تفتح رابطاً مباشرة عبر WinINet.",
    "URLDownloadToFileA":"تنزّل ملفاً من رابط وتحفظه على القرص.",
    "URLDownloadToFileW":"تنزّل ملفاً من رابط وتحفظه على القرص.",
    "FindResourceA":"تبحث عن مورد مضمن داخل الملف مثل أيقونة أو صورة أو نص.",
    "FindResourceW":"تبحث عن مورد مضمن داخل الملف مثل أيقونة أو صورة أو نص.",
    "LoadResource":"تحمّل مورداً مضمناً إلى الذاكرة.",
    "LockResource":"ترجع مؤشراً لبيانات مورد مضمن محمل.",
    "SizeofResource":"ترجع حجم مورد مضمن.",
    "CreateMutexA":"تنشئ Mutex لمنع تشغيل نسخ متعددة أو لتنسيق العمليات.",
    "CreateMutexW":"تنشئ Mutex لمنع تشغيل نسخ متعددة أو لتنسيق العمليات.",
    "OpenMutexA":"تفتح Mutex موجوداً للتحقق من نسخة أخرى.",
    "OpenMutexW":"تفتح Mutex موجوداً للتحقق من نسخة أخرى.",
    "CryptEncrypt":"تشفّر بيانات بواجهة تشفير Windows القديمة.",
    "CryptDecrypt":"تفك تشفير بيانات بواجهة تشفير Windows القديمة.",
    "BCryptEncrypt":"تشفّر بيانات بواجهة BCrypt الحديثة.",
    "BCryptDecrypt":"تفك تشفير بيانات بواجهة BCrypt الحديثة.",
    "toupper":"تحول حرفاً إلى حرف كبير.",
    "strlen":"تحسب طول نص.",
    "strrchr":"تبحث عن آخر ظهور لحرف داخل نص.",
    "strcat":"تلصق نصاً بنهاية نص آخر.",
    "strncat":"تلصق عدداً محدوداً من حروف نص بنهاية نص آخر.",
    "strstr":"تبحث عن نص داخل نص آخر.",
    "memcpy":"تنسخ بيانات من الذاكرة إلى مكان آخر.",
    "memset":"تملأ منطقة ذاكرة بقيمة واحدة.",
    "memcmp":"تقارن منطقتي ذاكرة.",
    "malloc":"تحجز ذاكرة ديناميكية.",
    "free":"تحرر ذاكرة محجوزة بـmalloc.",
    "_initterm":"دالة داخلية لتهيئة مكتبة تشغيل C.",
    "_adjust_fdiv":"دالة توافق داخلية قديمة لحسابات الفاصلة العائمة في مكتبة C.",
    "installer":"دالة تصدير اسمها المثبّت؛ غالباً نقطة بدء تثبيت المكون أو الفيروس.",
}

WSOCK_ORDINALS = {
    1:"accept: قبول اتصال شبكي وارد.", 2:"bind: ربط مقبس بعنوان ومنفذ.",
    3:"closesocket: إغلاق مقبس شبكي.", 4:"connect: الاتصال بخادم عبر الشبكة.",
    9:"htons: تحويل رقم منفذ لترتيب بايتات الشبكة.", 10:"inet_addr: تحويل عنوان IP نصي لرقم.",
    11:"inet_ntoa: تحويل عنوان IP رقمي لنص.", 13:"listen: انتظار اتصالات شبكية واردة.",
    15:"ntohs: تحويل رقم من ترتيب بايتات الشبكة.", 16:"recv: استقبال بيانات شبكية.",
    17:"recvfrom: استقبال بيانات مع عنوان المرسل.", 18:"select: مراقبة مقبس لمعرفة جاهزيته.",
    19:"send: إرسال بيانات شبكية.", 20:"sendto: إرسال بيانات لعنوان محدد.",
    21:"setsockopt: ضبط خيارات مقبس شبكي.", 23:"socket: إنشاء مقبس اتصال شبكي.",
    52:"gethostbyname: البحث عن عنوان جهاز باسمه.", 57:"gethostname: قراءة اسم الجهاز على الشبكة.",
    111:"WSAGetLastError: قراءة آخر خطأ شبكي.", 115:"WSAStartup: تهيئة مكتبة شبكة Windows.",
    116:"WSACleanup: إنهاء استخدام مكتبة شبكة Windows.",
}

def library_explanation(name):
    if not name:
        return "مكتبة غير معروفة الاسم في جدول الاستيراد."
    return LIBRARY_EXPLANATIONS.get(name.lower(), "مكتبة يعتمد عليها الملف؛ عملها الدقيق يظهر من دوالها المستوردة وسياق النصوص.")

def function_explanation(name, dll=None, ordinal=None):
    if ordinal is not None:
        if (dll or "").lower() == "wsock32.dll" and ordinal in WSOCK_ORDINALS:
            return WSOCK_ORDINALS[ordinal]
        return "دالة مستوردة برقمها فقط دون اسم ظاهر؛ معرفة عملها تحتاج جدول أرقام المكتبة أو تحليل الكود في Ghidra."
    if not name:
        return "دالة بلا اسم ظاهر؛ تحتاج تحليل الكود لمعرفة عملها."
    if name in FUNCTION_EXPLANATIONS:
        return FUNCTION_EXPLANATIONS[name]
    low = name.lower()
    rules = [
        (("window","dialog","menu","cursor","icon","messagebox","paint","draw","textout"), "دالة واجهة Windows للنوافذ أو الرسم أو النصوص."),
        (("file","directory","path","drive","volume"), "دالة تعامل مع الملفات أو المجلدات أو الأقراص."),
        (("process","thread"), "دالة تعامل مع العمليات أو الخيوط."),
        (("registry","reg"), "دالة تعامل مع ريجستري Windows."),
        (("service",), "دالة تعامل مع خدمات Windows."),
        (("socket","internet","http","ftp","url","wsa"), "دالة اتصال شبكي أو إنترنت."),
        (("crypt","cert","security","token","acl","sid"), "دالة أمان أو شهادات أو صلاحيات أو تشفير."),
        (("heap","memory","virtual","globalalloc"), "دالة إدارة ذاكرة."),
        (("time","date","tick","performance"), "دالة وقت أو قياس زمن."),
        (("string","char","lstr","wsprintf"), "دالة معالجة نصوص أو حروف."),
        (("resource","icon","bitmap","image"), "دالة موارد أو صور أو أيقونات مضمنة."),
        (("clipboard",), "دالة تعامل مع الحافظة."),
        (("keyboard","key","hotkey"), "دالة لوحة مفاتيح أو اختصارات."),
        (("mouse","cursorpos"), "دالة فأرة أو موضع مؤشر."),
        (("environment","profile"), "دالة متغيرات بيئة أو ملفات إعدادات."),
        (("locale","language","codepage","cpinfo"), "دالة لغة أو ترميز أو إعدادات محلية."),
        (("console",), "دالة نافذة أوامر Console."),
        (("event","mutex","semaphore","criticalsection","interlocked"), "دالة تنسيق ومزامنة بين الخيوط والعمليات."),
        (("ole","co","com"), "دالة مكونات COM/OLE في Windows."),
        (("shell","folder","recycle"), "دالة واجهة Windows shell أو المجلدات."),
        (("shutdown","exitwindows","power"), "دالة إيقاف تشغيل أو طاقة أو إنهاء جلسة."),
    ]
    for keys, text in rules:
        if any(k in low for k in keys):
            return text
    return "دالة نظام أو مكتبة؛ عملها الدقيق يحتاج سياق استدعائها في الكود أو توثيقها الرسمي."

def string_explanation(value):
    v = value.strip()
    low = v.lower()
    base = re.split(r"[\\/]", low)[-1]
    if base in LIBRARY_EXPLANATIONS:
        return f"مكتبة {base}: " + LIBRARY_EXPLANATIONS[base]
    if "winlogon" in low or "ginadll" in low or "msgina" in low:
        return "مؤشر Winlogon/GINA: يرتبط بواجهة تسجيل دخول Windows وقد يستخدم للثبات أو اعتراض بيانات الدخول."
    if "appinit_dlls" in low:
        return "قيمة AppInit_DLLs في الريجستري: تحمّل DLL داخل عمليات كثيرة، وتستخدم للثبات إذا كتبها برنامج خبيث."
    if r"currentversion\run" in low:
        return "مفتاح Run في الريجستري: يشغّل برنامجاً تلقائياً عند دخول المستخدم."
    if base in {"outlook.exe","thebat.exe","msimn.exe","thunderbird.exe"}:
        return "اسم برنامج بريد؛ ظهوره في ملف خبيث يرجح استهداف البريد أو اعتراض رسائله."
    if base.endswith(".ini"):
        return "اسم ملف إعدادات INI يقرأ منه البرنامج خيارات أو بيانات تشغيل."
    if base.endswith(".sys"):
        return "اسم ملف تعريف Driver يعمل عادة بصلاحيات نظام عالية."
    if base.endswith(".dll"):
        return "اسم مكتبة DLL قد يحمّلها البرنامج أو ينسخها أو يبحث عنها وقت التشغيل."
    if base.endswith(".exe"):
        return "اسم برنامج تنفيذي قد يشغّله الملف أو يبحث عنه أو يستهدفه."
    if "ocsp" in low:
        return "رابط OCSP من شهادة التوقيع الرقمي للتحقق أن الشهادة لم تُلغَ."
    if ".crl" in low or "/crl" in low:
        return "رابط CRL من شهادة التوقيع الرقمي لقائمة الشهادات الملغية."
    if "globalsign" in low:
        return "رابط جهة إصدار شهادة التوقيع الرقمي GlobalSign، وغالباً جزء من بيانات الشهادة لا اتصال خبيث."
    if "sordum.org" in low:
        return "نطاق ناشر Windows Update Blocker، ويدل على هوية الناشر المعلنة في الملف."
    if "adobe" in low or "xmpmeta" in low or "photoshop" in low:
        return "بيانات XMP وصفية داخل صورة أو أيقونة مضمنة صُنعت ببرنامج Adobe، وليست خادم تحكم."
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", v):
        return "رقم إصدار أو ثابت عنوان شبكي عام؛ معناه يحدد من سياقه، ووجوده وحده ليس اتصالاً."
    if "system32" in low:
        return "مسار مجلد نظام Windows؛ الكتابة فيه تحتاج غالباً صلاحيات مدير وتستحق التدقيق."
    if any(x in low for x in ("cmd.exe","command.com","powershell","rundll32","regsvr32")):
        return "أمر أو أداة نظام قد تستخدم لتشغيل كود أو DLL أو أوامر إضافية."
    if low.startswith(("http://","https://","www.")):
        return "رابط شبكي مضمن؛ قد يكون موقع ناشر أو تحديث أو شهادة، وقد يكون خادم تحكم إذا كان مجهولاً واقترن بسلوك خبيث."
    return "نص مهم بحسب قواعد الفحص؛ معناه يحدد من سياقه داخل الكود."

def ar_display(text):
    """Shape Arabic correctly for Tkinter, which has no native RTL text shaping."""
    if text is None:
        return ""
    text = str(text)
    if not any("\u0600" <= ch <= "\u06ff" for ch in text):
        return text
    try:
        import arabic_reshaper
        from bidi.algorithm import get_display
        return "\n".join(
            get_display(arabic_reshaper.reshape(line)) if any("\u0600" <= ch <= "\u06ff" for ch in line) else line
            for line in text.split("\n")
        )
    except Exception:
        return text

def entropy(blob):
    if not blob: return 0.0
    n = len(blob); counts = collections.Counter(blob)
    return -sum((c/n) * math.log2(c/n) for c in counts.values())

def ts_text(ts):
    try:
        if 0 <= ts < 4102444800:
            return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).isoformat()
    except Exception:
        pass
    return None

class PEError(ValueError):
    pass

def analyze_bytes(name, data):
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise PEError("الملف ليس PE يبدأ بـMZ")
    def u16(o): return struct.unpack_from("<H", data, o)[0]
    def u32(o): return struct.unpack_from("<I", data, o)[0]
    def u64(o): return struct.unpack_from("<Q", data, o)[0]
    def cstr(o, limit=4096):
        if o is None or o < 0 or o >= len(data): return None
        end = data.find(b"\0", o, min(len(data), o + limit))
        if end < 0: end = min(len(data), o + limit)
        return data[o:end].decode("utf-8", "replace")

    pe = u32(0x3c)
    if pe < 0 or pe + 24 > len(data) or data[pe:pe+4] != b"PE\0\0":
        raise PEError("توقيع PE غير صالح")
    coff = pe + 4
    machine, nsec, timestamp, symptr, nsyms, optsize, chars = struct.unpack_from("<HHIIIHH", data, coff)
    opt = coff + 20
    magic = u16(opt); is64 = magic == 0x20b
    if magic not in (0x10b, 0x20b):
        raise PEError("صيغة Optional Header غير معروفة")
    dd = opt + (112 if is64 else 96)
    dir_names = ["export","import","resource","exception","certificate","relocation","debug","architecture",
                 "global_ptr","tls","load_config","bound_import","iat","delay_import","clr","reserved"]
    dirs = {}
    for i, dname in enumerate(dir_names):
        rva, size = struct.unpack_from("<II", data, dd + i*8)
        dirs[dname] = {"rva": hex(rva), "size": size}

    sections = []
    sec_off = opt + optsize
    for i in range(nsec):
        o = sec_off + i*40
        sname = data[o:o+8].split(b"\0")[0].decode("latin1", "replace")
        vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", data, o+8)
        schars = u32(o+36); raw = data[rawptr:rawptr+rawsize]
        sections.append({
            "name": sname, "virtual_address": hex(va), "virtual_size": vsize,
            "raw_pointer": hex(rawptr), "raw_size": rawsize, "entropy": round(entropy(raw), 4),
            "characteristics": hex(schars), "executable": bool(schars & 0x20000000),
            "readable": bool(schars & 0x40000000), "writable": bool(schars & 0x80000000),
        })

    def rva2off(rva):
        for s in sections:
            va = int(s["virtual_address"], 16); span = max(s["virtual_size"], s["raw_size"])
            if va <= rva < va + span:
                return int(s["raw_pointer"], 16) + (rva - va)
        if rva < u32(opt+60): return rva
        return None

    def parse_imports(directory):
        rva = int(dirs[directory]["rva"], 16)
        off = rva2off(rva) if rva else None
        result = []
        if off is None: return result
        thunk_size = 8 if is64 else 4; fmt = "<Q" if is64 else "<I"
        ordinal_flag = 1 << (63 if is64 else 31)
        for i in range(512):
            desc = off + i*20
            if desc + 20 > len(data): break
            oft, tds, fwd, name_rva, ft = struct.unpack_from("<IIIII", data, desc)
            if not any((oft, tds, fwd, name_rva, ft)): break
            noff = rva2off(name_rva)
            dll = cstr(noff) if noff is not None else None
            funcs = []; toff = rva2off(oft or ft)
            if toff is not None:
                for j in range(8192):
                    pos = toff + j*thunk_size
                    if pos + thunk_size > len(data): break
                    val = struct.unpack_from(fmt, data, pos)[0]
                    if val == 0: break
                    if val & ordinal_flag:
                        funcs.append({"ordinal": val & 0xffff, "name": None})
                    else:
                        foff = rva2off(val & 0x7fffffff)
                        funcs.append({"hint": u16(foff) if foff is not None else None,
                                      "name": cstr(foff+2) if foff is not None else None})
            for f in funcs:
                f["explanation"] = function_explanation(f.get("name"), dll, f.get("ordinal"))
            result.append({"dll": dll, "explanation": library_explanation(dll), "function_count": len(funcs), "functions": funcs,
                           "timestamp": tds, "forwarder_chain": fwd,
                           "original_first_thunk": hex(oft), "first_thunk": hex(ft)})
        return result

    imports = parse_imports("import")
    delay_imports = parse_imports("delay_import") if dirs["delay_import"]["size"] else []

    exports = []; export_directory = None
    erva = int(dirs["export"]["rva"], 16); eoff = rva2off(erva) if erva else None
    if eoff is not None and eoff + 40 <= len(data):
        _c, ets, _maj, _min, name_rva, base, nfunc, nnames, addr_funcs, addr_names, addr_ord = \
            struct.unpack_from("<IIHHIIIIIII", data, eoff)
        names = {}; noff = rva2off(addr_names); ooff = rva2off(addr_ord)
        if noff is not None and ooff is not None:
            for i in range(nnames):
                nrva = u32(noff + i*4); idx = u16(ooff + i*2)
                names[idx] = cstr(rva2off(nrva))
        foff = rva2off(addr_funcs)
        if foff is not None:
            for i in range(nfunc):
                frva = u32(foff + i*4)
                item = {"ordinal": base+i, "name": names.get(i), "rva": hex(frva),
                        "explanation": function_explanation(names.get(i)) if names.get(i) else "دالة مصدرة برقمها فقط؛ عملها يحتاج تحليل الكود."}
                if erva <= frva < erva + dirs["export"]["size"]:
                    item["forwarder"] = cstr(rva2off(frva))
                exports.append(item)
        export_directory = {"dll_name": cstr(rva2off(name_rva)), "timestamp_raw": ets,
                            "timestamp_utc": ts_text(ets), "ordinal_base": base,
                            "function_count": nfunc, "named_count": nnames}

    ascii_strings = [{"offset": hex(m.start()), "value": m.group().decode("ascii", "replace")}
                     for m in re.finditer(rb"[\x20-\x7e]{4,}", data)]
    utf16_strings = [{"offset": hex(m.start()), "value": m.group().decode("utf-16le", "replace")}
                     for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", data)]
    all_strings = ascii_strings + utf16_strings
    interesting = []
    for s in all_strings:
        tags = [label for label, pat in STRING_RULES if pat.search(s["value"])]
        if tags:
            interesting.append({**s, "tags": tags, "explanation": string_explanation(s["value"])})

    embedded = []
    for m in re.finditer(rb"MZ", data):
        i = m.start()
        if i == 0 or i + 0x40 > len(data): continue
        try:
            epe = struct.unpack_from("<I", data, i+0x3c)[0]
            if 0 < epe < 4096 and data[i+epe:i+epe+4] == b"PE\0\0":
                ecoff = i + epe + 4
                emachine, ensec, ets, _a, _b, _c, echars = struct.unpack_from("<HHIIIHH", data, ecoff)
                embedded.append({"offset": hex(i), "machine": hex(emachine), "sections": ensec,
                                 "timestamp_utc": ts_text(ets), "is_dll": bool(echars & 0x2000)})
        except Exception:
            pass

    last_raw = max([int(s["raw_pointer"],16)+s["raw_size"] for s in sections] or [0])
    cert_size = dirs["certificate"]["size"]
    packer_hits = [label for sig, label in PACKER_SIGS.items() if sig in data]
    section_hints = [s["name"] for s in sections if s["name"].lower() in SECTION_HINTS]
    imported_names = {f["name"] for imp in imports+delay_imports for f in imp["functions"] if f.get("name")}
    string_values = [s["value"] for s in all_strings]
    capabilities = []
    for label, apis in CAPABILITY_RULES:
        hits = sorted(imported_names.intersection(apis))
        # بعض الدوال قد تُستدعى ديناميكياً وتظهر كنص فقط
        text_hits = sorted({a for a in apis if a not in hits and any(a == v for v in string_values)})
        if hits or text_hits:
            capabilities.append({"capability": label, "imported_apis": hits, "string_only_apis": text_hits})

    high_entropy = [s for s in sections if s["entropy"] >= 7.0]
    writable_exec = [s["name"] for s in sections if s["writable"] and s["executable"]]
    obfuscation = []
    if packer_hits: obfuscation.append("بصمة Packer/Protector معروفة: " + ", ".join(packer_hits))
    if section_hints: obfuscation.append("أسماء أقسام مرتبطة بالتغليف: " + ", ".join(section_hints))
    if high_entropy: obfuscation.append("أقسام عالية Entropy ‏(≥7.0): " + ", ".join(s["name"] for s in high_entropy))
    if writable_exec: obfuscation.append("أقسام قابلة للكتابة والتنفيذ معاً: " + ", ".join(writable_exec))
    if embedded: obfuscation.append("PE مضمن داخل الملف عند: " + ", ".join(e["offset"] for e in embedded))
    if "GetProcAddress" in imported_names and ({"LoadLibraryA","LoadLibraryW"} & imported_names):
        obfuscation.append("تحميل ديناميكي للدوال قد يخفي جزءاً من السلوك عن جدول imports")
    if len(imports) <= 1 and len(data) > 20000:
        obfuscation.append("عدد مكتبات مباشرة قليل جداً بالنسبة لحجم الملف")
    if not obfuscation:
        obfuscation.append("لا دليل قوياً على Packing كامل من الفحوص الأولية")

    compiler_hints = []
    joined = "\n".join(string_values)
    if "Microsoft Visual C++ Runtime Library" in joined: compiler_hints.append("Microsoft Visual C++ Runtime")
    if any((imp["dll"] or "").lower().startswith("msvcr") for imp in imports): compiler_hints.append("MSVC Runtime DLL")
    if "Go build" in joined or "runtime.goexit" in joined: compiler_hints.append("Go")
    if ".NET" in joined or dirs["clr"]["size"]: compiler_hints.append(".NET/CLR")

    return {
        "file": name, "size": len(data),
        "hashes": {a: hashlib.new(a, data).hexdigest() for a in ("md5","sha1","sha256")},
        "overall_entropy": round(entropy(data), 4),
        "pe_offset": hex(pe),
        "coff": {"machine": hex(machine),
                 "machine_name": {0x14c:"Intel 386 (x86)",0x8664:"AMD64 (x64)",0xaa64:"ARM64"}.get(machine,"unknown"),
                 "sections": nsec, "timestamp_raw": timestamp, "timestamp_utc": ts_text(timestamp),
                 "characteristics": hex(chars), "is_dll": bool(chars & 0x2000),
                 "is_executable": bool(chars & 0x0002)},
        "optional": {"format": "PE32+" if is64 else "PE32", "entry_point_rva": hex(u32(opt+16)),
                     "image_base": hex(u64(opt+24) if is64 else u32(opt+28)),
                     "size_of_image": u32(opt+56), "size_of_headers": u32(opt+60),
                     "checksum": hex(u32(opt+64)), "subsystem": u16(opt+68),
                     "dll_characteristics": hex(u16(opt+70))},
        "data_directories": dirs, "sections": sections,
        "imports": imports, "delay_imports": delay_imports,
        "library_count": len(imports),
        "imported_function_count": sum(x["function_count"] for x in imports),
        "exports": exports, "export_directory": export_directory,
        "strings": {"ascii_count": len(ascii_strings), "utf16le_count": len(utf16_strings),
                    "ascii": ascii_strings, "utf16le": utf16_strings},
        "interesting_strings": interesting,
        "embedded_pe": embedded,
        "overlay": {"last_section_end": last_raw, "bytes_after_sections": max(0, len(data)-last_raw),
                    "certificate_size": cert_size, "signed_certificate_present": bool(cert_size)},
        "packer_signature_hits": packer_hits, "section_name_hints": section_hints,
        "compiler_hints": compiler_hints, "capabilities": capabilities,
        "obfuscation_assessment": obfuscation,
        "safety_note": "Static analysis only: the sample was read as bytes and was not executed.",
    }


UPX_VERSION = "5.3.1"
UPX_WINDOWS_URL = "https://github.com/upx/upx/releases/download/v5.3.1/upx-5.3.1-win64.zip"
UPX_WINDOWS_SHA256 = "9ff51d1646153b33e8c595b02a4f042fe76be6e7f0abcb752918373ac1f9af04"

def is_upx_packed(result):
    return "UPX" in result.get("packer_signature_hits", []) or any(
        name.lower().startswith("upx") for name in result.get("section_name_hints", []))

def find_upx():
    bundled = Path(getattr(sys, "_MEIPASS", "")) / ("upx.exe" if os.name == "nt" else "upx")
    if bundled.is_file():
        return str(bundled)
    found = shutil.which("upx")
    if found:
        return found
    if os.name == "nt":
        cache = Path(os.environ.get("LOCALAPPDATA", tempfile.gettempdir())) / "QaherStaticAnalyzer" / f"upx-{UPX_VERSION}" / "upx.exe"
        if cache.is_file():
            return str(cache)
    return None

def download_upx_windows():
    """Download official UPX once, verify its SHA-256, and cache only upx.exe."""
    if os.name != "nt":
        raise RuntimeError("تنزيل UPX التلقائي متاح لنسخة Windows؛ ثبّت upx من مدير حزم نظامك.")
    cache_dir = Path(os.environ.get("LOCALAPPDATA", tempfile.gettempdir())) / "QaherStaticAnalyzer" / f"upx-{UPX_VERSION}"
    cache_dir.mkdir(parents=True, exist_ok=True)
    archive = cache_dir / "upx-win64.zip"
    with urllib.request.urlopen(UPX_WINDOWS_URL, timeout=60) as response:
        archive.write_bytes(response.read())
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    if digest != UPX_WINDOWS_SHA256:
        archive.unlink(missing_ok=True)
        raise RuntimeError("بصمة حزمة UPX المنزلة لا تطابق البصمة الرسمية؛ أُلغي الاستخدام.")
    with zipfile.ZipFile(archive) as zf:
        member = next((n for n in zf.namelist() if n.lower().endswith("/upx.exe") or n.lower() == "upx.exe"), None)
        if not member:
            raise RuntimeError("لم أجد upx.exe داخل الحزمة الرسمية.")
        target = cache_dir / "upx.exe"
        target.write_bytes(zf.read(member))
    archive.unlink(missing_ok=True)
    return str(target)

def unpack_upx_file(path, upx_path=None):
    """Unpack a copy with UPX. The sample itself is never executed or modified."""
    source = Path(path)
    upx = upx_path or find_upx()
    if not upx:
        raise RuntimeError("UPX غير موجود. في Windows ستعرض الأداة تنزيله الرسمي مرة واحدة عند الحاجة.")
    out_dir = Path(tempfile.gettempdir()) / "QaherStaticAnalyzer-unpacked"
    out_dir.mkdir(parents=True, exist_ok=True)
    output = out_dir / (source.stem + ".unpacked" + source.suffix)
    if output.exists():
        output.unlink()
    proc = subprocess.run([upx, "-d", "-o", str(output), str(source)],
                          capture_output=True, text=True, timeout=120)
    if proc.returncode != 0 or not output.is_file():
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        raise RuntimeError("فشل فك ضغط UPX" + (": " + detail[-1] if detail else "."))
    return output

def analyze_file(path):
    p = Path(path)
    return analyze_bytes(p.name, p.read_bytes())

def esc(x): return html.escape("" if x is None else str(x))

def html_report(results):
    cards = []
    for r in results:
        imp_rows = "".join(
            f"<tr><td dir='ltr'>{esc(i['dll'])}</td><td>{i['function_count']}</td>"
            f"<td><b>{esc(i.get('explanation',''))}</b><ul>" + "".join(
                f"<li><span dir='ltr' class='mono'>{esc(f.get('name') or 'ordinal '+str(f.get('ordinal')))}</span>: {esc(f.get('explanation',''))}</li>"
                for f in i['functions']) + "</ul></td></tr>"
            for i in r["imports"]) or "<tr><td colspan='3'>لا imports مباشرة</td></tr>"
        exp_rows = "".join(
            f"<tr><td>{e['ordinal']}</td><td dir='ltr' class='mono'>{esc(e.get('name') or e.get('forwarder') or '')}</td><td dir='ltr'>{esc(e['rva'])}</td></tr>"
            for e in r["exports"]) or "<tr><td colspan='3'>لا exports</td></tr>"
        sec_rows = "".join(
            f"<tr><td dir='ltr'>{esc(s['name'])}</td><td>{s['raw_size']}</td><td>{s['virtual_size']}</td>"
            f"<td>{s['entropy']:.4f}</td><td><div class='bar'><span style='width:{min(100,s['entropy']/8*100):.1f}%'></span></div></td>"
            f"<td>{'X' if s['executable'] else ''}{'W' if s['writable'] else ''}{'R' if s['readable'] else ''}</td></tr>"
            for s in r["sections"])
        cap_items = "".join(
            f"<li><b>{esc(c['capability'])}</b><br><span dir='ltr' class='mono'>{esc(', '.join(c['imported_apis']+c['string_only_apis']))}</span></li>"
            for c in r["capabilities"]) or "<li>لا قدرات واضحة من القواعد الأولية</li>"
        str_items = "".join(
            f"<li><span dir='ltr' class='mono'>{esc(s['offset'])}</span> — <span dir='ltr' class='mono'>{esc(s['value'])}</span>"
            f"<br><small>{esc(s.get('explanation',''))}</small></li>"
            for s in r["interesting_strings"][:120]) or "<li>لا نصوص مهمة بحسب القواعد</li>"
        cards.append(f"""
        <section class='card'>
          <h2 dir='ltr'>{esc(r['file'])}</h2>
          <div class='grid'>
            <div><b>الحجم</b><br>{r['size']} bytes</div>
            <div><b>النوع</b><br>{'DLL' if r['coff']['is_dll'] else 'EXE'} / {esc(r['optional']['format'])} / {esc(r['coff']['machine_name'])}</div>
            <div><b>Timestamp UTC</b><br><span dir='ltr'>{esc(r['coff']['timestamp_utc'])}</span></div>
            <div><b>Entry Point</b><br><span dir='ltr'>{esc(r['optional']['entry_point_rva'])}</span></div>
            <div><b>المكتبات المباشرة</b><br>{r['library_count']}</div>
            <div><b>الدوال المستوردة</b><br>{r['imported_function_count']}</div>
            <div><b>Exports</b><br>{len(r['exports'])}</div>
            <div><b>Entropy الكلي</b><br>{r['overall_entropy']:.4f}</div>
          </div>
          <p class='mono' dir='ltr'>MD5: {esc(r['hashes']['md5'])}<br>SHA-1: {esc(r['hashes']['sha1'])}<br>SHA-256: {esc(r['hashes']['sha256'])}</p>
          <h3>تقييم Packing / Obfuscation</h3><ul>{''.join('<li>'+esc(x)+'</li>' for x in r['obfuscation_assessment'])}</ul>
          <h3>القدرات المحتملة</h3><ul>{cap_items}</ul>
          <h3>المكتبات والدوال المستوردة</h3>
          <table><tr><th>Library</th><th>Functions</th><th>Imported functions</th></tr>{imp_rows}</table>
          <h3>Exports</h3><table><tr><th>Ordinal</th><th>Name</th><th>RVA</th></tr>{exp_rows}</table>
          <h3>الأقسام وEntropy</h3>
          <table><tr><th>Section</th><th>Raw size</th><th>Virtual size</th><th>Entropy</th><th>Bar</th><th>Flags</th></tr>{sec_rows}</table>
          <h3>النصوص والمؤشرات المهمة</h3><ul class='strings'>{str_items}</ul>
        </section>""")
    return f"""<!doctype html><html lang='ar' dir='rtl'><head><meta charset='utf-8'>
<title>{APP_NAME} Report</title><style>
body{{font-family:Tahoma,Arial,sans-serif;background:#0f172a;color:#e5e7eb;margin:0;padding:24px;line-height:1.7}}
h1{{color:#38bdf8}} .card{{background:#111827;border:1px solid #334155;border-radius:16px;padding:22px;margin:22px auto;max-width:1150px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}} .grid div{{background:#1e293b;border-radius:12px;padding:12px}}
table{{width:100%;border-collapse:collapse;margin:12px 0}} th,td{{border:1px solid #334155;padding:8px;vertical-align:top;text-align:right}}
th{{background:#1e3a5f}} .mono{{font-family:Consolas,monospace;word-break:break-all}} .bar{{height:12px;background:#334155;border-radius:99px;overflow:hidden;min-width:110px}}
.bar span{{display:block;height:100%;background:#f59e0b}} small{{color:#93c5fd}} .strings li{{margin-bottom:8px}}
@media print{{body{{background:white;color:#111}} .card{{break-inside:avoid;border-color:#bbb}}}}
</style></head><body><h1>{APP_NAME}</h1>
<p>تقرير تحليل ثابت فقط. لم تُشغَّل أي عينة؛ قُرئت البايتات وحُللت بنيتها ونصوصها واستدعاءاتها.</p>
{''.join(cards)}</body></html>"""

def summary_text(r):
    lines = [
        f"File: {r['file']}", f"Size: {r['size']} bytes",
        f"Type: {'DLL' if r['coff']['is_dll'] else 'EXE'} / {r['optional']['format']} / {r['coff']['machine_name']}",
        f"Timestamp UTC: {r['coff']['timestamp_utc']}",
        f"Entry Point RVA: {r['optional']['entry_point_rva']}",
        f"Libraries: {r['library_count']} | Imported functions: {r['imported_function_count']} | Exports: {len(r['exports'])}",
        f"Overall entropy: {r['overall_entropy']:.4f}",
        f"MD5: {r['hashes']['md5']}", f"SHA-256: {r['hashes']['sha256']}",
        "", "Packing / Obfuscation:",
        *[f"- {x}" for x in r["obfuscation_assessment"]],
        "", "Capabilities:",
        *[f"- {c['capability']}: {', '.join(c['imported_apis']+c['string_only_apis'])}" for c in r["capabilities"]],
    ]
    return "\n".join(lines)

def run_gui():
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
    root = tk.Tk(); root.title(f"{APP_NAME} {VERSION}"); root.geometry("1180x760")
    results = []
    result_paths = []
    top = ttk.Frame(root, padding=10); top.pack(fill="x")
    ttk.Label(top, text=ar_display("Qaher Static Analyzer — تحليل ثابت دون تشغيل العينة"), font=("Tahoma", 14, "bold")).pack(side="left")
    notebook = ttk.Notebook(root); notebook.pack(fill="both", expand=True, padx=10, pady=10)
    tabs = {}
    for key, label in [("summary","الملخص"),("imports","Libraries / Imports"),("exports","Exports"),
                       ("sections","Sections / Entropy"),("strings","Strings"),("capabilities","Capabilities")]:
        frame = ttk.Frame(notebook); notebook.add(frame, text=ar_display(label))
        text = tk.Text(frame, wrap="word", font=("Tahoma", 11)); text.pack(fill="both", expand=True)
        tabs[key] = text
    status = tk.StringVar(value=ar_display("اختر ملف PE واحداً أو أكثر. الأداة تقرأ البايتات فقط ولا تشغّل العينة."))
    ttk.Label(root, textvariable=status, padding=8).pack(fill="x")

    def set_text(key, value):
        tabs[key].delete("1.0", "end"); tabs[key].insert("1.0", ar_display(value))
    def render():
        set_text("summary", "\n\n".join(summary_text(r) for r in results))
        set_text("imports", "\n\n".join(
            r["file"] + "\n" + "\n\n".join(
                f"{i['dll']} ({i['function_count']}) — {i.get('explanation','')}\n" +
                "\n".join(
                    f"  - {f.get('name') or 'ordinal '+str(f.get('ordinal'))}: {f.get('explanation','')}"
                    for f in i["functions"])
                for i in r["imports"]) for r in results))
        set_text("exports", "\n\n".join(
            r["file"] + "\n" + ("\n".join(f"{e['ordinal']}: {e.get('name') or e.get('forwarder') or ''} @ {e['rva']} — {e.get('explanation','')}" for e in r["exports"]) or "No exports")
            for r in results))
        set_text("sections", "\n\n".join(
            r["file"] + "\n" + "\n".join(
                f"{s['name']:<10} raw={s['raw_size']:<8} virtual={s['virtual_size']:<8} entropy={s['entropy']:.4f} "
                f"flags={'X' if s['executable'] else '-'}{'W' if s['writable'] else '-'}{'R' if s['readable'] else '-'}"
                for s in r["sections"]) for r in results))
        set_text("strings", "\n\n".join(
            r["file"] + f"  ASCII={r['strings']['ascii_count']} UTF16={r['strings']['utf16le_count']}\n" +
            "\n".join(f"{s['offset']}  {s['value']}  [{s.get('explanation','')}]" for s in r["interesting_strings"])
            for r in results))
        set_text("capabilities", "\n\n".join(
            r["file"] + "\n" + "\n".join(
                f"- {c['capability']}: {', '.join(c['imported_apis']+c['string_only_apis'])}" for c in r["capabilities"])
            for r in results))
    def open_files():
        paths = filedialog.askopenfilenames(title=ar_display("اختر ملفات PE للتحليل الثابت"),
                                            filetypes=[("PE files","*.exe *.dll *.sys"),("All files","*.*")])
        if not paths: return
        results.clear(); result_paths.clear(); errors = []
        for p in paths:
            try:
                results.append(analyze_file(p)); result_paths.append(p)
            except Exception as e: errors.append(f"{Path(p).name}: {e}")
        render(); status.set(ar_display(f"تم تحليل {len(results)} ملفاً ثابتاً دون تشغيلها." + (" أخطاء: " + " | ".join(errors) if errors else "")))

    def unpack_upx():
        packed = [(path, result) for path, result in zip(result_paths, results) if is_upx_packed(result)]
        if not packed:
            messagebox.showinfo(APP_NAME, ar_display("لا يوجد ملف مضغوط بـUPX بين الملفات المحللة. إذا كان الملف مشفراً أو مضغوطاً بأداة أخرى، فلا يمكن فكه تلقائياً دون معرفة الخوارزمية والمفتاح أو تحليل كود فك التشفير."))
            return
        upx = find_upx()
        if not upx:
            if os.name != "nt":
                messagebox.showwarning(APP_NAME, ar_display("UPX غير مثبت على هذا النظام."))
                return
            approved = messagebox.askyesno(APP_NAME, ar_display("UPX غير موجود. هل أنزّل النسخة الرسمية 5.3.1 من GitHub مرة واحدة؟ حجم الحزمة نحو 693 كيلوبايت، وستتحقق الأداة من بصمتها قبل استخدامها."))
            if not approved:
                return
            try:
                status.set(ar_display("جارٍ تنزيل UPX الرسمي والتحقق من بصمته...")); root.update_idletasks()
                upx = download_upx_windows()
            except Exception as e:
                messagebox.showerror(APP_NAME, ar_display(str(e))); return
        added = 0; errors = []
        for path, _result in packed:
            try:
                unpacked = unpack_upx_file(path, upx)
                results.append(analyze_file(unpacked)); result_paths.append(str(unpacked)); added += 1
            except Exception as e:
                errors.append(f"{Path(path).name}: {e}")
        render()
        status.set(ar_display(f"تم فك ضغط {added} ملف UPX على نسخة مؤقتة وتحليلها دون تشغيل العينة." + (" أخطاء: " + " | ".join(errors) if errors else "")))
    def export(kind):
        if not results:
            messagebox.showwarning(APP_NAME, ar_display("حلّل ملفاً أولاً.")); return
        ext = ".html" if kind == "html" else ".json"
        path = filedialog.asksaveasfilename(defaultextension=ext, filetypes=[(kind.upper(), "*"+ext)])
        if not path: return
        content = html_report(results) if kind == "html" else json.dumps(results, ensure_ascii=False, indent=2)
        Path(path).write_text(content, encoding="utf-8")
        status.set(ar_display("تم حفظ التقرير: ") + path)
    ttk.Button(top, text=ar_display("فتح ملفات PE"), command=open_files).pack(side="right", padx=4)
    ttk.Button(top, text=ar_display("فك ضغط UPX"), command=unpack_upx).pack(side="right", padx=4)
    ttk.Button(top, text=ar_display("تصدير HTML"), command=lambda: export("html")).pack(side="right", padx=4)
    ttk.Button(top, text=ar_display("تصدير JSON"), command=lambda: export("json")).pack(side="right", padx=4)
    root.mainloop()

def main(argv=None):
    parser = argparse.ArgumentParser(description="Static PE analyzer. Samples are never executed.")
    parser.add_argument("files", nargs="*", help="PE files to analyze")
    parser.add_argument("--json", dest="json_out", help="Write JSON report")
    parser.add_argument("--html", dest="html_out", help="Write HTML report")
    parser.add_argument("--gui", action="store_true", help="Open graphical interface")
    parser.add_argument("--unpack-upx", action="store_true", help="Also unpack UPX-packed copies and analyze them")
    args = parser.parse_args(argv)
    if args.gui or not args.files:
        run_gui(); return 0
    results = [analyze_file(p) for p in args.files]
    if args.unpack_upx:
        for path, result in list(zip(args.files, results)):
            if is_upx_packed(result):
                results.append(analyze_file(unpack_upx_file(path)))
    for r in results:
        print(summary_text(r)); print()
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.html_out:
        Path(args.html_out).write_text(html_report(results), encoding="utf-8")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
