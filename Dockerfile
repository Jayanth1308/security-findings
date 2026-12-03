# Dashboard image. Deploy to Cloud Run with IAP in front; mount or bake roles.yaml,
# and point --db at the findings database the scan job produces.
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY findings/ findings/
USER nobody
EXPOSE 8080
CMD ["python", "-m", "findings", "serve", "--host", "0.0.0.0", "--port", "8080", "--db", "/data/findings.db", "--roles", "/config/roles.yaml"]
