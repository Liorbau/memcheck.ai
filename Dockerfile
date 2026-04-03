FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libc6-dev \
    make \
    python3 \
    python3-pip \
    binutils \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip3 install --no-cache-dir -r requirements.txt

COPY mem_tracker.c makefile ./
RUN make libmemtracker.so

COPY leak_analyzer.py .env.example ./
COPY leaky_app.c ./

ENTRYPOINT ["python3", "leak_analyzer.py"]
