FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
EXPOSE 5000
# Bind to 0.0.0.0 only inside the container's own isolated network -- never expose
# this container's port to the public internet.
ENV FLASK_RUN_HOST=0.0.0.0
CMD ["python", "-c", "import app; app.init(); app.app.run(host='0.0.0.0', port=5000, threaded=True)"]
