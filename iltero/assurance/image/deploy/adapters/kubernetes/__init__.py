"""The Kubernetes adapter. It reads what the pipeline recorded about a workload that a cluster runs."""

from iltero.assurance.image.deploy.adapters.kubernetes.reader import KubernetesReader

__all__ = ["KubernetesReader"]
