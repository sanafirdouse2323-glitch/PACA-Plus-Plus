FROM openpolicyagent/opa:1.23.1@sha256:b4a5203fcec399b3e5e246197dcdc7677c5adf6aa9e32c4b71d31231d118f9ae
COPY production_service/opa/data.json /bundle/data.json
COPY production_service/opa/policies /bundle/policies
EXPOSE 8181
CMD ["run", "--server", "--addr=0.0.0.0:8181", "--log-format=json", "/bundle"]
