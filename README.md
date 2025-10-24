# Capture Analysis (PCAPNG + PyQt5)

## 使用 uv 管理环境（Windows PowerShell）

- 安装 uv（如未安装）：
  - PowerShell: `iwr -useb https://astral.sh/uv/install.ps1 | iex`
- 创建并使用虚拟环境：
  - 创建 venv 到项目本地：`uv venv .venv`
  - 激活：`./.venv/Scripts/Activate.ps1`
- 同步依赖：
  - `uv sync`（根据 `pyproject.toml` 安装依赖）
- 运行应用：
  - `uv run python main.py`
  - 或激活 venv 后直接：`python main.py`

## 功能概览
- 解析 pcapng（Section/Interface/EnhancedPacket）并提取基础协议字段
- 可视化：
  - 每秒数据包数、每秒字节数（折线）
  - 协议分布（柱状）
  - 端点 TopN（表格）

## 入口
- `main.py`

## 备注
- 依赖项由 uv 管理，`requirements.txt` 仅作为参考，不再建议使用 `pip install -r requirements.txt`。
