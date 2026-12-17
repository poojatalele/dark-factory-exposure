FROM python:3.12-slim
WORKDIR /srv
COPY app ./app
ENV DATA_DIR=/data PORT=8080 PYTHONUNBUFFERED=1
EXPOSE 8080
CMD ["python", "-m", "app.main"]
