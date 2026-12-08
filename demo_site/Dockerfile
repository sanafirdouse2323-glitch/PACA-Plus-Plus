FROM python:3.12-alpine
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=8080
RUN adduser -D -H -s /sbin/nologin paca
WORKDIR /app
COPY --chown=paca:paca server.py index.html app.js ./
USER paca
EXPOSE 8080
CMD ["python", "server.py"]
