"""
Pacote para demonstrações de quebra de RSA (educacional).
"""

from .gnfs_toy import factor_gnfs_toy
from .sage_gnfs import factor_with_sage

__all__ = ["factor_gnfs_toy", "factor_with_sage"]

