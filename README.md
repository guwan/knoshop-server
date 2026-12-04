# knoshop-server

knoshop 的版本知识中台（四个仓库之一）：Java 26 + Kotlin + Spring Boot 4.2 + PostgreSQL 17 + Flyway。

**只做版本决策**：维护 OS 矩阵、软件版本、服务包编排、脚本校验和；执行体调用 `GET /api/v1/resolve` 获得"该系统该装什么版本"。管理端（knoshop-server-web）负责维护这些数据。

## 快速开始

```bash
# 1. PostgreSQL 17（示例）
createdb knoshop

# 2. 配置
export KSHOP_DB_PASSWORD=...      # jdbc:postgresql://localhost:5432/knoshop
export KSHOP_API_KEY=...          # knoshop 机器调用凭证
export KSHOP_ADMIN_PASSWORD=...   # 管理端引导账号密码
export KSHOP_JWT_SECRET=...       # base64 的 32+ 字节密钥

# 3. 运行（Gradle 9.2+，toolchain JDK 26）
./gradlew bootRun
```

## 关键端点

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/v1/resolve?osFamily=&osVersion=&arch=&packCode=` | 版本解析（exact → fallback-version → fallback-arch → KSH-4404） |
| GET | `/api/v1/packs` / `/api/v1/packages` / `/api/v1/scripts/{packCode}` | 服务包 / 可用版本 / 脚本与 sha256 |
| POST | `/api/v1/admin/auth/login` | JWT 登录（access 30min + refresh 7d） |
| CRUD | `/api/v1/admin/os-releases` 等 | 管理端数据维护（写操作即失效解析缓存） |
| POST | `/api/v1/admin/resolve/test` | 解析测试台（与生产同一套服务代码） |

机器接口走 `X-Api-Key`（常量时间比较）；管理接口走 Bearer JWT；Actuator 仅暴露 health/info/metrics。

## 数据

Flyway 迁移 `src/main/resources/db/migration/V1__init.sql`：建表 + Ubuntu/Debian 基线与 `standard` 服务包示例数据（**示意值，上线前必须实测替换**）。`script` 表中的 sha256 对应 knoshop 仓库 `scripts/packs/standard/install.sh` 当前内容。

## License

Apache-2.0
