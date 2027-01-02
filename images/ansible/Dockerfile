# NetOps config management: Ansible and its collections, driven by runner.py (stdlib) over a unix socket.
# Nothing of the repo is baked in: the ansible/ tree and config/ are mounted read-only by compose.
# Runs as uid 10001 on a read-only root filesystem: HOME and Ansible's temp dirs are on the tmpfs /tmp.
FROM python:3.12-slim

RUN apt-get update \
 && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends openssh-client \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/netops-ansible
COPY requirements.txt requirements.yml ./
RUN pip install --no-cache-dir -r requirements.txt \
 && ansible-galaxy collection install -r requirements.yml -p /usr/share/ansible/collections \
 && (pip uninstall -y pip setuptools wheel 2>/dev/null || true)
COPY runner.py ./runner.py

RUN useradd --system --uid 10001 --home-dir /tmp --shell /usr/sbin/nologin ansible
USER 10001
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 HOME=/tmp \
    ANSIBLE_CONFIG=/ansible/ansible.cfg ANSIBLE_LOCAL_TEMP=/tmp/ansible-local
CMD ["python", "/opt/netops-ansible/runner.py"]
