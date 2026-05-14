# AI-Powered Network Intrusion Detection System
# Use a Python 3.11 slim image
FROM python:3.11-slim

# Install libpcap for Scapy
RUN apt-get update && apt-get install -y \
    libpcap-dev \
    tcpdump \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /app

# Copy dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application files
COPY . .

# Generate the synthetic model if not already present
RUN python train_model.py --samples 5000 --verbose

# Expose port
EXPOSE 5000

# Start application
# Eventlet is required for optimal SocketIO performance
CMD ["gunicorn", "-k", "eventlet", "-w", "1", "-b", "0.0.0.0:5000", "app:create_app()"]
