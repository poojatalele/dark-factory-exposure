FROM python:3.12-slim
WORKDIR /app
COPY exposure ./exposure
RUN python -m compileall -q exposure
ENV DATA_DIR=/app/data PYTHONUNBUFFERED=1 PORT=8080
CMD ["python", "-m", "exposure"]
