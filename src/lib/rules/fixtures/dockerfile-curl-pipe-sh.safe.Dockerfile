FROM ubuntu:22.04
RUN apt-get update && apt-get install -y curl
RUN curl -fsSL -o /tmp/install.sh https://example.com/install.sh \
    && sha256sum -c /tmp/install.sha256 \
    && sh /tmp/install.sh
USER appuser
CMD ["app"]
