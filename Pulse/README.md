# Pulse — Public Production Deployment Guide

## 1. One-Click Cloud Deploy (Render.com)
1. Push this `pulse_fullstack` folder to a GitHub repository.
2. In Render, choose **New → Blueprint** and select your repo (`render.yaml` is included).
3. Render automatically provisions:
   - The **Node.js web service** with HTTPS and a public URL (`https://pulse-social-app.onrender.com`).
   - A managed **PostgreSQL database** (`DATABASE_URL` injected automatically).
   - A generated **`JWT_SECRET`**.
4. Share your public URL—anyone can click **Log In → Sign Up** to create their own account.

## 2. Deploy Anywhere with Docker
```bash
docker build -t pulse-app .
docker run -p 3000:3000 -e NODE_ENV=production -e JWT_SECRET=your-secret -e DATABASE_URL=postgres://... pulse-app
```

## 3. Run Locally
```bash
npm install
npm start
```
Open `http://localhost:3000`. Without `DATABASE_URL`, it automatically uses `data/db.json` for local testing.
