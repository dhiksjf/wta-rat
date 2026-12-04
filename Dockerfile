FROM python:3.11-slim

WORKDIR /app
COPY c2 /app/c2
COPY web /app/web
COPY implant /app/implant

ENV PYTHONUNBUFFERED=1 \
    C2_HOST=0.0.0.0 \
    C2_PORT=8443 \
    PORT=8080 \
    PANEL_TOKEN=wta-admin-8443

EXPOSE 8080 8443

CMD ["python", "/app/c2/server.py"]
