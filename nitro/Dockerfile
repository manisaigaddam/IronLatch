FROM m1-kmstool-enclave-cli:local AS aws
FROM ubuntu:26.04@sha256:d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 python3-pycryptodome ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/m1
COPY --from=aws /kmstool_enclave_cli ./kmstool_enclave_cli
COPY --from=aws /usr/lib64/libnsm.so ./nsm/libnsm.so
COPY payload/ ./payload/
COPY enclave.py protocol.py ./
RUN LD_LIBRARY_PATH=/opt/m1/nsm ldd /opt/m1/kmstool_enclave_cli > /tmp/kmstool-libraries \
    && cat /tmp/kmstool-libraries && ! grep -F 'not found' /tmp/kmstool-libraries

FROM runtime
COPY kms.json owner-public.json ./
CMD ["python3", "/opt/m1/enclave.py"]
