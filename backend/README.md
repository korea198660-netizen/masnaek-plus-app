# قاعدة بيانات مصنعك بلس

الاختيار: **Cloudflare Workers + D1** على الخطة المجانية، بموارد جديدة باسم `masnaek-plus` فقط.

## ما ينفذه هذا المجلد

- `migrations/0001_init.sql`: جداول العملاء والمزودين والطلبات ودعوات المزودين والعروض والتقييمات والإعدادات وسجل إجراءات الإدارة.
- `src/index.js`: API يحمي بيانات العميل عن المزودين، ويخفي هوية المزود عن العميل حتى اختيار عرضه، ويدعو حتى 6 مزودين معتمدين مطابقين (قابل للتغيير إلى 12 من الإدارة).
- جلسات العميل والمزود برموز عشوائية لا تُحفظ في قاعدة البيانات إلا بصورة مشفرة SHA-256.
- إجراءات الإدارة محمية بسر `ADMIN_TOKEN` في Cloudflare، ولا يوضع السر في GitHub أو الواجهة.

## الربط بعد موافقة صاحب حساب Cloudflare

1. ربط حساب Cloudflare من رابط الاتصال الآمن الذي يظهر في المحادثة.
2. إنشاء قاعدة D1 جديدة باسم `masnaek-plus` فقط، من دون تعديل أي مشروع قائم.
3. وضع معرّف القاعدة مكان `REPLACE_WITH_D1_DATABASE_ID` في `wrangler.toml`.
4. تطبيق `migrations/0001_init.sql` على القاعدة البعيدة.
5. ضبط سر `ADMIN_TOKEN` بقيمة عشوائية طويلة داخل Cloudflare فقط.
6. نشر Worker باسم `masnaek-plus-api`.
7. وضع رابط Worker في `../config.js` داخل `window.MASNAEK_API_BASE` ثم دفع التعديل إلى GitHub Pages.
8. اختبار حي: إنشاء طلب من جلسة، ثم قراءته عبر API مستقل أو جلسة ثانية، والتأكد أن بيانات العميل لا تظهر للمزود وأن هوية المزود لا تظهر للعميل قبل الاختيار.

أوامر Wrangler المكافئة بعد تسجيل الدخول الآمن:

```bash
cd backend
npm install
npx wrangler d1 create masnaek-plus
# ضع database_id الناتج في wrangler.toml
npx wrangler d1 migrations apply masnaek-plus --remote
npx wrangler secret put ADMIN_TOKEN
npx wrangler deploy
```

لا توجد بيانات دفع في هذه الخطوات، ولا تُستخدم أي موارد تخص جهات أخرى.
