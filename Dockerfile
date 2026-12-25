FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir --upgrade pip && pip install --no-cache-dir -r requirements.txt

COPY bot.py config.json ./

ENV PYTHONUNBUFFERED=1
ENV TZ=Europe/Moscow

CMD ["python", "bot.py"]
