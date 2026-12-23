# Installation

The project needs Python 3.10 or later and the Rego engine
[regorus](https://github.com/microsoft/regorus). regorus is written in Rust and
is **not published on PyPI**, so it is installed in a separate step. Choose the
option that fits your machine.

## Option 1: Google Colab (no installation)

Open [`notebooks/demo_colab.ipynb`](../notebooks/demo_colab.ipynb) in Google
Colab and run all cells. The notebook installs everything and runs the tests
and the scripted benchmark.

## Option 2: prebuilt wheel (Linux, Windows, macOS)

Each release of this project carries wheels of regorus compiled from the
pinned upstream commit (see `.github/workflows/regorus-wheels.yml`).

1. Download the wheel for your system from the
   [Releases page](https://github.com/MiracleDvm/agent-policy-gateway/releases):
   `...manylinux...x86_64.whl` for Linux, `...win_amd64.whl` for Windows,
   `...macosx...whl` for macOS. The wheels use the stable ABI and work with
   any Python 3.10 or later.
2. Create a virtual environment and install:

   Linux and macOS:

   ```bash
   git clone https://github.com/MiracleDvm/agent-policy-gateway.git
   cd agent-policy-gateway
   python -m venv .venv
   source .venv/bin/activate
   pip install path/to/regorus-*.whl
   pip install -e ".[dev]"
   pytest
   ```

   Windows (PowerShell):

   ```powershell
   git clone https://github.com/MiracleDvm/agent-policy-gateway.git
   cd agent-policy-gateway
   python -m venv .venv
   .venv\Scripts\Activate.ps1
   pip install path\to\regorus-0.15.0-cp310-abi3-win_amd64.whl
   pip install -e ".[dev]"
   pytest
   ```

   If PowerShell refuses to run `Activate.ps1`, run
   `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once, or use
   `.venv\Scripts\activate.bat` from `cmd`.

## Option 3: compile regorus from source

You need a Rust toolchain ([rustup](https://rustup.rs)); on Windows, also the
"Desktop development with C++" workload of the Visual Studio Build Tools.

```bash
git clone https://github.com/microsoft/regorus.git
cd regorus
git checkout d55cb5df6af6cca59b8ab2f989ba12d23710dce4
pip install maturin
maturin build --release -m bindings/python/Cargo.toml -o wheelhouse
pip install --no-index --find-links wheelhouse regorus
```

On Windows, [WSL](https://learn.microsoft.com/windows/wsl/install) (Ubuntu)
with the Linux instructions is usually the simplest path.

## Optional extras

| Extra | Installs | Needed for |
|---|---|---|
| `gemini` | `google-genai` | the Gemini demo and the multilingual study |
| `analysis` | `matplotlib` | the figure of the multilingual analysis |
| `test` | `pytest` | running the tests |
| `dev` | `pytest`, `ruff` | contributing |

Example: `pip install -e ".[gemini,analysis,dev]"`.

## API key

The Gemini examples read the key from the environment variable
`GEMINI_API_KEY`. Never write the key in code, notebooks or commits. In Colab,
store it in **Secrets** and read it with `google.colab.userdata`.

```bash
export GEMINI_API_KEY="..."          # Linux, macOS
$env:GEMINI_API_KEY = "..."          # Windows PowerShell
```
