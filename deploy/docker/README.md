# NullSec Docker & Compose Deployment

## 1-Click Self-Hosted Server

```bash
cd deploy/docker
docker compose up -d
```

The server listens at `http://localhost:4000` with persistent SQLite storage in the `nullsec_data` volume.

## Building Kubernetes Component Images

```bash
docker build --target server       -f deploy/docker/Dockerfile -t ghcr.io/chamesh2019/nsec-server:0.4.0 .
docker build --target agent        -f deploy/docker/Dockerfile -t ghcr.io/chamesh2019/nsec-agent:0.4.0 .
docker build --target k8s-injector -f deploy/docker/Dockerfile -t ghcr.io/chamesh2019/nsec-k8s-injector:0.4.0 .
docker build --target k8s-operator -f deploy/docker/Dockerfile -t ghcr.io/chamesh2019/nsec-k8s-operator:0.4.0 .
```
