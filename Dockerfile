FROM python:3.11-slim

WORKDIR /app

# Copy necessary files to the container
COPY pyproject.toml README.md /app/
COPY src/ /app/src/

#RUN pip install --no-cache-dir .
RUN python -m pip install --no-cache-dir --upgrade pip \
 && python -m pip install --no-cache-dir . 

ENTRYPOINT ["srp_file_analyzer"]