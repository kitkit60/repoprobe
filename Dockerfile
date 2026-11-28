FROM python:3.10-slim AS runtime

LABEL org.opencontainers.image.title="repoprobe" \
      org.opencontainers.image.source="https://github.com/kitkit60/repoprobe" \
      org.opencontainers.image.licenses="MIT"

RUN groupadd --gid 10001 repoprobe && useradd --uid 10001 --gid repoprobe --home /tmp repoprobe
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY repoprobe ./repoprobe
RUN pip install --no-cache-dir . && chown -R repoprobe:repoprobe /app

USER repoprobe:repoprobe
ENTRYPOINT ["repoprobe"]
CMD ["--help"]
