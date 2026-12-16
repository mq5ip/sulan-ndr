# deploy/certs

该目录用于存放 `install.sh` 生成（或复用）的 TLS 证书：

- `server.crt`：证书（自签，CN=sulan-ndr，RSA 2048，825 天有效）
- `server.key`：私钥（权限 600）

说明：

- 证书**不入库、不随发布包分发**；`install.sh install` / `upgrade` 在证书缺失时自动生成自签证书，
  已存在则复用，升级与卸载（默认）都不会删除证书。
- 生产环境建议替换为 CA 签发证书：将证书与私钥按上述文件名放到本目录（或 `ndr.env` 中
  `NDR_TLS_CERT` / `NDR_TLS_KEY` 指向的路径），然后执行 `ndrctl restart`。
- Docker 模式默认把本目录挂载到容器 `/app/certs`；若目录为空，容器入口脚本会在有 `openssl` 时
  自动生成自签证书。
- `ndrctl doctor` 会检查证书是否存在、私钥权限（600/400）以及是否 30 天内过期。
