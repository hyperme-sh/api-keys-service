FROM python:3.13-bookworm AS install
COPY wheelhouse/ /wheelhouse/
COPY *.whl /candidate/
RUN python -m venv /opt/runtime && /opt/runtime/bin/pip install --no-cache-dir --no-index --no-deps /wheelhouse/*.whl && /opt/runtime/bin/pip install --no-deps /candidate/*.whl && /opt/runtime/bin/pip check

FROM python:3.13-slim-bookworm
COPY --from=install /opt/runtime /opt/runtime
LABEL org.opencontainers.image.source="https://github.com/hyperme-sh/api-keys-service"
ENV PATH=/opt/runtime/bin:$PATH
USER 65532:65532
ENTRYPOINT ["python", "-Im", "api_keys_service.main"]
