FROM openpolicyagent/opa:1.21.3@sha256:22a9db16423b94d2acbd4a94da3bebeb79583ed6a52ac15cad459d3de2dbbc4d
ENV PORT=8080
COPY data.json /bundle/data.json
COPY policies /bundle/policies
EXPOSE 8080
CMD ["run", "--server", "--addr=0.0.0.0:8080", "--log-format=json", "/bundle"]
