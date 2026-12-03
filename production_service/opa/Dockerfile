FROM openpolicyagent/opa:1.21.3@sha256:22a9db16423b94d2acbd4a94da3bebeb79583ed6a52ac15cad459d3de2dbbc4d
COPY production_service/opa /bundle
CMD ["run", "--server", "--addr=0.0.0.0:8181", "--log-format=json", "/bundle"]
