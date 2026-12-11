# Viero AI

To'liq web-ilova, CLI, Telegram tarif boti, FastAPI backend va AWS deploy to'plami.

## Ishga tushirish (Lokal / AWS)
```bash
pip install -r requirements_backend.txt
uvicorn viero_backend:app --host 0.0.0.0 --port 8000
```

Docker / AWS EC2 orqali:
```bash
cp .env.aws.example .env.aws
chmod +x deploy_aws.sh && ./deploy_aws.sh
```
