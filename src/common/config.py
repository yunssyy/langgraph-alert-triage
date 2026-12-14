"""读取 config/config.yaml(缺失或解析失败时返回空配置,由调用方用默认值)。"""
from pathlib import Path

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_PATH = _PROJECT_ROOT / "config" / "config.yaml"


def load_config(path=None):
    p = Path(path) if path else DEFAULT_CONFIG_PATH
    if not p.exists():
        return {}
    try:
        import yaml
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}
