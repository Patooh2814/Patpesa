FROM python:3.12-slim
WORKDIR /app
COPY patpesa_server.py app.html ./
ENV PORT=8080 DB_PATH=/data/patpesa.db PYTHONUNBUFFERED=1
EXPOSE 8080
CMD ["python", "patpesa_server.py"]
