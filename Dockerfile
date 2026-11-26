FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DEPLOY_TARGET=cloud_run \
    BIND_HOST=0.0.0.0 \
    PORT=8080 \
    PYTHONPATH=/app/src
RUN useradd -m -u 10001 appuser
WORKDIR /app
COPY --chown=appuser:appuser src/ /app/src/
COPY --chown=appuser:appuser datasets/ /app/datasets/
RUN chmod -R a+rX /app/src /app/datasets
USER appuser
EXPOSE 8080
CMD ["python3", "-m", "wheelcap.cli", "serve"]
