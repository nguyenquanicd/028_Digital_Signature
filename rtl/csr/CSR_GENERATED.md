# Generated CSR block

Do not edit these files by hand (rule R-073). Change the workbook and run `vlsit_csr_generate.py generate` again (R-074).

| Item | Value |
|---|---|
| Generator | APB-CSR-Generator/CSR_Generation.py (https://github.com/nguyenquanicd/APB-CSR-Generator) |
| Generator commit | a5ec92e |
| Workbook | spec/VLSIT_DIGITAL_SIGNATURE_CSR.xlsx |
| Workbook SHA-256 | 2b17a2a0cf9a9b88add60357f73c33df432f9b01c1c9a40a320c9d05b6ce1906 |
| Sheet | ASYNC_CSR |
| Module | m_vlsit_csr_dsig |
| Synchronizer module | m_vlsit_csr_sync (the generator calls it m_csr_sync; renamed for the m_vlsit_ prefix) |
| Generator version | 3.7 |
| PARA_ASYNCHRONOUS default | 1 (register clock i_clk_reg) |
| Registers | 42 |
| Generated | 2026-12-24T23:13:33 |
| Ports | 296 (checked against the workbook) |

| File | SHA-256 |
|---|---|
| m_vlsit_csr_dsig.sv | 5d7d253c7a8c7e2c6cb86da00e8ad285f5720dc9959ff572bcb53a424aa78931 |
| m_vlsit_csr_sync.sv | 0d9de566441f4a8f4291bb8f540a8831e24b833f5514db7d0753451ed573d5a2 |

The SHA-256 values of the RTL files are those with LF line ends (`.gitattributes`). `verification/env/misc/check_csr.py` compares the
register definition, the workbook, these values and `debug.json`.
