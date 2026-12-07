FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv/app
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --create-home --shell /usr/sbin/nologin dotmcp \
    && install -d -o dotmcp -g dotmcp /data
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY integration/production/app/ ./app/
COPY dot4qq_core/ ./dot4qq_core/
COPY dot4qq_connect/ ./dot4qq_connect/
USER dotmcp
EXPOSE 8000
CMD ["uvicorn", "app.service:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--no-access-log"]
