# VULN INTELLIGENCE PLATFORM

منصة بحثية تجمع معلومات الثغرات المُفصح عنها علناً، وتحفظها في PostgreSQL مع
تاريخ للتغييرات، وتعرضها عبر REST API وواجهة ويب عربية/إنجليزية.

**المنصة للقراءة والتنبيه المعلوماتي فقط:** لا تفحص أهدافاً، ولا تشغّل قوالب
Nuclei أو exploits، ولا ترسل طلبات إلى أنظمة مستهدفة.

## المكونات

- **PostgreSQL:** سجل موحّد مع مصادر مستقلة، المنتجات المتأثرة، المقاييس،
  المراجع، التقنيات، الوسوم، وسجل تغييرات الحقول.
- **مجمعات البيانات:** NVD، مستودع قوالب Nuclei (قراءة YAML آمنة دون تشغيله)،
  HackerOne Hacktivity للتقارير المفصح عنها، CISA KEV، وEPSS.
- **REST API للقراءة فقط:** بحث وترشيح، تفاصيل السجل، الإحصائيات، التقنيات،
  حالة المصادر، وفحوص صحة الخدمة.
- **واجهة ويب:** لوحة معلومات، أرشيف قابل للبحث والتصفية، صفحات التقنيات
  والمصادر والتحليلات، تفاصيل السجلات، وتصدير نتائج الصفحة الحالية إلى CSV.
- **GitHub Actions:** جمع دوري كل ساعتين، استيراد تاريخي عند الطلب، اختبارات،
  ونشر الواجهة إلى GitHub Pages.

## مصادر البيانات وملاحظات

| المصدر | البيانات | الاعتماد |
|---|---|---|
| NVD CVE API 2.0 | CVE والوصف وCVSS وCWE وCPE والمراجع | مفتاح API اختياري لرفع حد الطلبات |
| Nuclei templates | قوالب أضيفت أو عُدّلت حديثاً؛ التصنيف والوصف والبيانات الوصفية غير التنفيذية | Git |
| HackerOne Hacktivity | التقارير العامة المُفصح عنها | بيانات اعتماد API شخصية مطلوبة |
| CISA KEV | كتالوج الثغرات المستغلة المعروفة والمنتجات والإجراءات | لا |
| FIRST EPSS | تقدير EPSS وتاريخه ومئينه | لا |

تُخزّن EPSS منفصلة عن CVSS؛ EPSS احتمال تقديري وليس دليلاً على وقوع استغلال.
كما أن وجود قالب Nuclei لا يثبت أن خادماً بعينه متأثر. مصادر Bugcrowd و
Intigriti وYesWeHack غير مضافة لعدم توفر API عام موثق للتقارير المفصح عنها.

## المتطلبات والإعداد

- Python 3.12+
- PostgreSQL 14+ (Neon مناسب؛ لا يتضمن المشروع استضافة قاعدة بيانات)
- Git على جهاز/مشغّل جمع البيانات لقراءة تغييرات مستودع قوالب Nuclei

1. أنشئ قاعدة PostgreSQL، ثم انسخ `.env.example` إلى `.env` واملأ عناوين
   الاتصال. تُحمّل الإعدادات المحلية تلقائياً؛ لا ترفع `.env` أو بيانات
   الاعتماد إلى Git.
2. استخدم ثلاث صلاحيات منفصلة:
   - `DATABASE_URL`: صلاحية كتابة لمجمّع البيانات.
   - `DATABASE_URL_MIGRATION`: صلاحية إدارة المخطط فقط أثناء الترحيلات.
   - `DATABASE_URL_RO`: صلاحية قراءة فقط لخدمة API.
3. أضف متغيرات HackerOne الشخصية إذا أردت تفعيل هذا المصدر. غيابها يجعل
   عملية مصدر HackerOne تفشل بوضوح، مع استمرار جمع بقية المصادر.
4. ثبّت الحزم وشغّل المخطط:

   ```bash
   python -m venv .venv
   source .venv/bin/activate
   python -m pip install -r requirements.txt
   alembic upgrade head
   ```

   على Windows فعّل البيئة عبر `.venv\Scripts\Activate.ps1`، ثم نفّذ الأوامر
   نفسها في PowerShell.

لإنشاء دور قراءة مستقل في PostgreSQL، امنحه `CONNECT` على قاعدة البيانات و
`USAGE` على schema `public` و`SELECT` على جداولها. اضبط default privileges
للدور الذي ينشئ الجداول حتى يحصل دور القراءة على `SELECT` للجداول المستقبلية.
لا تستخدم بيانات اعتماد دور الكتابة في خدمة API.

## التشغيل المحلي

شغّل دورة جمع واحدة:

```bash
python main.py
```

شغّل API في نافذة أخرى:

```bash
uvicorn api:app --host 127.0.0.1 --port 8000 --reload
```

اختبر الجاهزية من `http://127.0.0.1:8000/readyz`، ووثائق OpenAPI من
`http://127.0.0.1:8000/docs`. لتجربة الواجهة، قدّم مجلد `web` على HTTP بدلاً
من فتح الملف مباشرة:

```bash
python -m http.server 8080 --directory web
```

الواجهة تستخدم `http://127.0.0.1:8000` تلقائياً على localhost. يجب أن تتضمن
`ALLOWED_ORIGINS` قيمة `http://localhost:8080` أو `http://127.0.0.1:8080`
بحسب عنوان فتح الواجهة.

للاستيراد التاريخي:

```bash
BACKFILL_DAYS=90 python backfill.py
```

في PowerShell اضبط `$env:BACKFILL_DAYS = "90"` قبل تشغيل `python backfill.py`.

## GitHub Actions

ارفع المشروع إلى GitHub، ثم أضف في **Settings → Secrets and variables →
Actions → Secrets**:

- `DATABASE_URL` — اتصال PostgreSQL بصلاحية الكتابة.
- `HACKERONE_API_USERNAME` و`HACKERONE_API_TOKEN` — لتفعيل مصدر HackerOne.
- `NVD_API_KEY` — اختياري.

يعمل `.github/workflows/run.yml` كل ساعتين أو يدوياً من Actions. يستخدم
`contents: read` ولا يكتب أي بيانات إلى المستودع. شغّل
`.github/workflows/backfill.yml` يدوياً لاختيار عدد أيام الاستيراد.

## API

لا توجد مسارات تعديل أو كتابة، وCORS يسمح بطلبات `GET` فقط من أصول الويب
المحددة. CORS ليس حاجز صلاحيات لعملاء غير المتصفح؛ صلاحية دور قاعدة البيانات
المقروءة فقط هي الحماية الأساسية للـ API:

| المسار | الغرض |
|---|---|
| `GET /healthz` و`GET /readyz` | صحة الخدمة واتصال قاعدة البيانات |
| `GET /search` | بحث وترشيح بـ `q`, `cve_id`, `technology`, `source`, `technique`, `record_kind`, `severity`, `status`, `since`, `until`, `page`, `page_size` |
| `GET /vulnerabilities/{uuid}` | تفاصيل السجل والمقاييس والمراجع والتغييرات |
| `GET /technologies` و`GET /technologies/{name}` | قائمة التقنيات وسجلاتها |
| `GET /stats` | أعداد الأرشيف حسب الفئات |
| `GET /sources/status` | أحدث تشغيل جمع مسجل لكل مصدر |

حد الطلبات الافتراضي `60/minute` ويمكن تغييره عبر `API_RATE_LIMIT`.
حدّد `ALLOWED_ORIGINS` إلى origins الواجهة الفعلية فقط، مفصولة بفواصل.

## نشر API والواجهة

### API على Render

أنشئ خدمة Web من ملف `render.yaml`، واضبط `DATABASE_URL_RO` و
`ALLOWED_ORIGINS` في إعدادات Render. عنوان قاعدة البيانات يجب أن يكون لدور
قراءة فقط. شغّل `alembic upgrade head` مرة واحدة باستخدام
`DATABASE_URL_MIGRATION` قبل استخدام API. فحص الصحة هو `/healthz` والجاهزية
المرتبطة بقاعدة البيانات هي `/readyz`.

### GitHub Pages

1. في **Settings → Pages** اختر النشر عبر **GitHub Actions**.
2. أضف متغير مستودع (Repository variable) باسم `VULN_API_BASE_URL` وقيمته
   عنوان HTTPS العام للـ API، مثل عنوان خدمة Render.
3. أضف origin الواجهة إلى `ALLOWED_ORIGINS` في خدمة API.
4. ادفع تغييرات إلى `main` لتشغيل `.github/workflows/pages.yml`.

إذا استخدمت نطاق API مخصصاً، حدّث `connect-src` في سياسة CSP داخل
`web/index.html` ليشمل مضيف API فقط. إعداد CSP محدود افتراضياً على نطاقات
Render وlocalhost.

## Docker

يبني `Dockerfile` خدمة API فقط:

```bash
docker build -t vuln-intelligence-api .
docker run --rm -p 8000:8000 \
  -e DATABASE_URL_RO="postgresql+psycopg://..." \
  -e ALLOWED_ORIGINS="https://your-user.github.io" \
  vuln-intelligence-api
```

لا تنفّذ الترحيلات تلقائياً عند بدء الخدمة؛ نفّذها بصلاحية migration منفصلة.
تعمل عمليات جمع المصادر عبر GitHub Actions أو `python main.py` بشكل مستقل.

## الاختبارات

```bash
python -m pytest -q
```

تغطي الاختبارات تصنيف المصادر، استخراج التقنيات، تنقيح الأخطاء، محوّل NVD،
قراءة قالب Nuclei الآمنة، ونقاط API الأساسية. لا تتصل الاختبارات بمصادر خارجية
أو بقاعدة بيانات فعلية.
