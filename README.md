# Qaher Static Analyzer

أداة تحليل ثابت لملفات Windows PE ‏(`EXE` و`DLL` و`SYS`) بواجهة عربية، تجمع الوظائف الأساسية من Detect It Easy وPE-bear وFLOSS وcapa وفحصاً أولياً قبل Ghidra.

## تنزيل نسخة Windows الجاهزة

من صفحة **Releases** في هذا المستودع نزّل:

```text
QaherStaticAnalyzer.exe
```

ثم شغّله بالنقر عليه مرتين. نسخة EXE لا تحتاج تثبيت Python.

## ماذا تحلل؟

- نوع الملف والمعمارية وEntry Point وTimestamp.
- عدد المكتبات المباشرة وأسماؤها.
- Imports وExports وعدد الدوال.
- أقسام PE وقيم Entropy وعلامات Packing وObfuscation.
- بصمات MD5 وSHA-1 وSHA-256.
- النصوص ASCII وUTF-16LE والمؤشرات المهمة.
- قدرات محتملة مثل Keylogging وحقن العمليات والثبات والاتصال الشبكي.
- ملفات PE المضمنة داخل العينة.
- تصدير تقرير HTML أو JSON.

## الأمان

الأداة **لا تُشغّل العينة أبداً**؛ تقرأ بايتات الملف فقط. مع ذلك، حلّل عينات الفيروسات داخل جهاز وهمي معزول أو Kali، ولا تفتح العينات بالنقر المزدوج.

## التشغيل من المصدر

Windows مع Python (ثبّت أولاً `pip install -r requirements.txt` لعرض العربية باتجاه صحيح):

```bat
run-windows.bat
```

Linux / Kali:

```bash
chmod +x run-linux.sh
./run-linux.sh
```

سطر الأوامر:

```bash
python qaher_static_analyzer.py sample.exe --html report.html --json report.json
```

## حدود الأداة

هذه أداة فرز وتحليل أولي. ليست بديلاً كاملاً عن Ghidra في فك التجميع والDecompilation، ولا عن FLOSS في فك النصوص المشفرة المعقدة، ولا عن capa في قواعد القدرات العميقة. القدرات المعروضة مؤشرات من التحليل الثابت، وليست إثباتاً لسلوك العينة عند التشغيل.
