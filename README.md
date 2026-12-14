# SHAHAR GAMING – הוראות העלאה ל-Render

## 1. GitHub
1. ב-github.com צור חשבון ולחץ New repository, שם: shahar-gaming, Private.
2. Add file > Upload files, והעלה את הקבצים: package.json, server.js, index.html, render.yaml, README.md.

## 2. Google (התחברות)
1. console.cloud.google.com > פרויקט חדש.
2. APIs & Services > OAuth consent screen: External, שם SHAHAR GAMING, מייל שלך.
3. Credentials > Create credentials > OAuth client ID > Web application.
4. ב-Authorized redirect URIs הוסף: https://כתובת-האתר-שלך.onrender.com/auth/google/callback
5. העתק את Client ID ואת Client secret.

## 3. Render
1. dashboard.render.com > New > Blueprint > בחר את המאגר shahar-gaming.
2. הזן: GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, ADMIN_EMAILS (המייל שלך ב-Google, אפשר כמה עם פסיק).
3. Apply. כשהפריסה נגמרת, העתק את הכתובת של האתר והוסף אותה ב-Google כ-Redirect URI (שלב 2.4).
