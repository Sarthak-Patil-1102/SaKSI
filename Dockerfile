FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd -m saksi && mkdir -p /data && chown saksi /data
USER saksi
ENV SAKSI_DATA=/data
EXPOSE 8000
# docker build -t saksi . && docker run --rm -p 127.0.0.1:8000:8000 saksi
CMD ["uvicorn", "server:app", "--host", "0.0.0.0", "--port", "8000"]
