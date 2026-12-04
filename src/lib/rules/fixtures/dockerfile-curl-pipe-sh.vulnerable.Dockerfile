FROM ubuntu:22.04
RUN apt-get update && apt-get install -y curl
RUN curl -fsSL https://example.com/install.sh | sh
USER appuser
CMD ["app"]
