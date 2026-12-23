# syntax=docker/dockerfile:1.7
# BuildKit exposes TARGETARCH as an automatic global argument for FROM
# stage selection. Do not redeclare it here, or its automatic value is shadowed.
# Official OPA v1.23.3 static release assets. BuildKit verifies each
# architecture-specific binary against the immutable GitHub release SHA-256.
FROM scratch AS opa-amd64
ADD --checksum=sha256:eb9f15fa31dcef64b0becae753dbd3e27ec6fe7641748614d4ea7903af50bd1c https://github.com/open-policy-agent/opa/releases/download/v1.23.3/opa_linux_amd64_static /opa

FROM scratch AS opa-arm64
ADD --checksum=sha256:74ebcc877967025eefbf609436ae620470ddb6a504547d577b717c5610fc85c5 https://github.com/open-policy-agent/opa/releases/download/v1.23.3/opa_linux_arm64_static /opa

# The pinned OPA 1.23.1 OCI image is used only as a CA-certificate source.
# The final image is scratch-based and contains the verified 1.23.3 binary,
# not the older OPA executable from this build stage.
FROM openpolicyagent/opa:1.23.1@sha256:b4a5203fcec399b3e5e246197dcdc7677c5adf6aa9e32c4b71d31231d118f9ae AS ca-certificates

# Dynamic stage selection is supported by FROM expansion; COPY --from
# expects a literal stage name and cannot interpolate TARGETARCH.
FROM opa-${TARGETARCH} AS selected-opa

FROM scratch AS runtime
COPY --from=selected-opa --chmod=0555 /opa /opa
COPY --from=ca-certificates /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY production_service/opa/data.json /bundle/data.json
COPY production_service/opa/policies /bundle/policies
USER 1000:1000
EXPOSE 8181
ENTRYPOINT ["/opa"]
CMD ["run", "--server", "--addr=0.0.0.0:8181", "--log-format=json", "/bundle"]
LABEL org.opencontainers.image.version="1.23.3"
LABEL org.opencontainers.image.source="https://github.com/open-policy-agent/opa"
