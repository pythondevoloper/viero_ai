# Viero AI — AWS Deploy Qo'llanmasi

Bu to'plam **Firebase (`viero-ai-32bce`)** ulangan `dev_v1_ai.html` hamda **FastAPI backend (`viero_backend.py`)** ni AWS ga joylash uchun tayyor.

## 1-usul: AWS EC2 (Docker + Nginx — 1 ta buyruq)

1. Fayllarni EC2 (Ubuntu) serverga yuklang.

2. `.env.aws.example` ni `.env.aws` ga nusxalab (`cp .env.aws.example .env.aws`), `VIERO_SECRET_KEY` va xohlasangiz `DATABASE_URL` (AWS RDS) ni yozing.

3. EC2 Security Group da `80` va `443` portlarni oching va ishga tushiring:

```
chmod +x deploy_aws.sh && ./deploy_aws.sh

```

## 2-usul: AWS App Runner / ECS Fargate

`Dockerfile` tayyor (`8000`-port, `/health` tekshiruvi bilan). GitHub repozitoriyangizni (`pythondevoloper/viero_ai`) AWS App Runner ga ulasangiz avtomatik build va deploy qiladi.

## 3-usul: AWS S3 Static Website (Eng arzon — Firebase bilan)

`dev_v1_ai.html` ichida Firebase Auth va Firestore allaqachon ulangani uchun uni S3 da ham yuritish mumkin:

```
chmod +x deploy_aws_s3.sh && ./deploy_aws_s3.sh sizning-bucket-nomingiz

```