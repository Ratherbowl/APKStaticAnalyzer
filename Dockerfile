LABEL org.opencontainers.image.source="https://github.com/ratherbowl/APKStaticAnalyzer"

FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    NLTK_DATA=/usr/local/share/nltk_data \
    APKTOOL_VERSION=2.12.1

# 1. Core runtime tools: Java 17, Python 3.10, Tesseract OCR, Graphviz, GNU utilities
RUN apt-get update && apt-get install -y --no-install-recommends \
    openjdk-17-jre-headless \
    python3 \
    python3-pip \
    tesseract-ocr \
    tesseract-ocr-eng \
    graphviz \
    file \
    gawk \
    grep \
    sed \
    findutils \
    coreutils \
    curl \
    git \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# 2. Pinned Apktool binary (avoids outdated Ubuntu apt package on newer SDK 35+ APKs)
RUN curl -fsSL "https://raw.githubusercontent.com/iBotPeaches/Apktool/v${APKTOOL_VERSION}/scripts/linux/apktool" \
        -o /usr/local/bin/apktool \
    && curl -fsSL "https://github.com/iBotPeaches/Apktool/releases/download/v${APKTOOL_VERSION}/apktool_${APKTOOL_VERSION}.jar" \
        -o /usr/local/bin/apktool.jar \
    && chmod +x /usr/local/bin/apktool

# 3. Android platform stub JARs for FlowDroid (no Android Studio required; prune legacy APIs < 21)
RUN git clone --depth 1 https://github.com/Sable/android-platforms.git /opt/android-platforms \
    && rm -rf /opt/android-platforms/.git \
    && find /opt/android-platforms -maxdepth 1 -type d -regextype posix-extended \
       -regex '.*/android-([1-9]|1[0-9]|20)$' -exec rm -rf {} +

WORKDIR /app

# 4. Python dependencies + NLTK corpora baked into the image
COPY requirements.txt /app/requirements.txt
RUN pip3 install --no-cache-dir -r /app/requirements.txt \
    && python3 -m nltk.downloader -d "${NLTK_DATA}" punkt punkt_tab wordnet omw-1.4

# 5. Pipeline code, FlowDroid JARs, and ADF bundle
COPY static_analysis.py flow_droid_script.py aviation_sources_sinks.txt /app/
COPY tools/ /app/tools/

RUN mkdir -p /app/adf/output /data/apks /data/results
COPY adf_delete.sh adf_health.sh toplevel.sh /app/adf/
COPY pyStatParser/ /app/adf/pyStatParser/
RUN sed -i 's/\r$//' /app/adf/*.sh && chmod +x /app/adf/*.sh

ENV APK_INPUT_DIR=/data/apks \
    ARTIFACTS_DIR=/data/results \
    ADF_DIR=/app/adf \
    ANDROID_JARS=/opt/android-platforms \
    MOBSF_URL=http://mobsf:8000 \
    JAVA_HEAP=8g

CMD ["python3", "/app/static_analysis.py"]

