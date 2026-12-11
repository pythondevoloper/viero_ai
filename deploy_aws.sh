#!/usr/bin/env bash
set -euo pipefail

# 1. EC2 (Ubuntu 22.04/24.04) da Docker o'rnatish (agar o'rnatilmagan bo'lsa)
if ! command -v docker >/dev/null 2>&1; then
  sudo apt-get update -y
  sudo apt-get install -y docker.io docker-compose-v2
  sudo systemctl enable --now docker
fi

# 2. .env.aws faylini tekshirish
if [ ! -f .env.aws ]; then
  cp .env.aws.example .env.aws
  echo "Diqqat: .env.aws yaratildi! Iltimos DATABASE_URL va VIERO_SECRET_KEY ni tahrirlang."
fi

# 3. Konteynerlarni ishga tushirish
sudo docker compose -f docker-compose.aws.yml up -d --build
echo "Viero AI AWS EC2 da 80-portda ishga tushdi!"
