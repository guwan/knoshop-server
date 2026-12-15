package dev.knoshop.server.api

import dev.knoshop.server.api.dto.AdminLoginRequest
import dev.knoshop.server.api.dto.AuditLogDto
import dev.knoshop.server.api.dto.OsReleaseDto
import dev.knoshop.server.api.dto.RefreshRequest
import dev.knoshop.server.api.dto.ResolveRequestDto
import dev.knoshop.server.api.dto.ResolveTestRequest
import dev.knoshop.server.api.dto.SoftwareVersionDto
import dev.knoshop.server.api.dto.TokenResponse
import dev.knoshop.server.domain.ResolveService
import dev.knoshop.server.domain.entity.OsRelease
import dev.knoshop.server.domain.entity.Pack
import dev.knoshop.server.domain.entity.Script
import dev.knoshop.server.domain.entity.Software
import dev.knoshop.server.domain.entity.SoftwareVersion
import dev.knoshop.server.domain.repository.AuditLogRepository
import dev.knoshop.server.domain.repository.OsReleaseRepository
import dev.knoshop.server.domain.repository.PackRepository
import dev.knoshop.server.domain.repository.ScriptRepository
import dev.knoshop.server.domain.repository.SoftwareRepository
import dev.knoshop.server.domain.repository.SoftwareVersionRepository
import dev.knoshop.server.infra.AuditService
import dev.knoshop.server.infra.security.JwtService
import dev.knoshop.server.support.ApiException
import dev.knoshop.server.support.ErrorCodes
import org.springframework.beans.factory.annotation.Value
import org.springframework.data.domain.PageRequest
import org.springframework.http.HttpStatus
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.transaction.annotation.Transactional
import org.springframework.web.bind.annotation.DeleteMapping
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.PutMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestHeader
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import java.time.Instant
import java.time.LocalDate
import java.util.UUID

@RestController
@RequestMapping("/api/v1/admin")
class AdminController(
    private val osReleaseRepository: OsReleaseRepository,
    private val softwareRepository: SoftwareRepository,
    private val softwareVersionRepository: SoftwareVersionRepository,
    private val packRepository: PackRepository,
    private val packItemRepository: dev.knoshop.server.domain.repository.PackItemRepository,
    private val scriptRepository: ScriptRepository,
    private val auditLogRepository: AuditLogRepository,
    private val resolveService: ResolveService,
    private val auditService: AuditService,
    private val jwtService: JwtService,
    private val passwordEncoder: PasswordEncoder,
    @Value("\${knoshop.admin.bootstrap-username:admin}") private val bootstrapUser: String,
    @Value("\${knoshop.admin.bootstrap-password}") private val bootstrapPassword: String
) {
    /** 明文仅用于首次启动注入；进入内存后立即用 BCrypt(cost=12) 散列，不落库、不回显。 */
    private val bootstrapHash: String =
        if (bootstrapPassword.startsWith("\$2")) bootstrapPassword
        else passwordEncoder.encode(bootstrapPassword) ?: error("password encoder returned null")

    @PostMapping("/auth/login")
    fun login(@RequestBody body: AdminLoginRequest): TokenResponse {
        val userMatches = body.username == bootstrapUser
        val passwordMatches = passwordEncoder.matches(body.password, bootstrapHash)
        if (!userMatches || !passwordMatches) {
            throw ApiException(HttpStatus.UNAUTHORIZED, ErrorCodes.UNAUTHORIZED, "invalid credentials")
        }
        val pair = jwtService.issue(body.username)
        auditService.record(body.username, "login", "admin", after = mapOf("username" to body.username))
        return TokenResponse(pair.accessToken, pair.refreshToken, pair.expiresIn)
    }

    @PostMapping("/auth/refresh")
    fun refresh(@RequestBody body: RefreshRequest): TokenResponse {
        val username = jwtService.validateRefresh(body.refreshToken)
            ?: throw ApiException(HttpStatus.UNAUTHORIZED, ErrorCodes.UNAUTHORIZED, "invalid refresh token")
        val pair = jwtService.issue(username)
        return TokenResponse(pair.accessToken, pair.refreshToken, pair.expiresIn)
    }

    @GetMapping("/os-releases")
    fun osReleases(): List<OsReleaseDto> =
        osReleaseRepository.findAll().map { OsReleaseDto.from(it) }

    @PostMapping("/os-releases")
    @Transactional
    fun createOsRelease(
        @RequestHeader(value = "X-Operator", defaultValue = "admin") operator: String,
        @RequestBody body: OsReleaseDto
    ): OsReleaseDto {
        val entity = osReleaseRepository.save(
            OsRelease(
                id = UUID.randomUUID(),
                family = body.family,
                version = body.version,
                arch = body.arch,
                codename = body.codename,
                eolDate = body.eolDate,
                enabled = body.enabled,
                createdAt = Instant.now(),
                updatedAt = Instant.now()
            )
        )
        afterWrite(operator, "create-os-release", "os_release/${entity.id}", body)
        return OsReleaseDto.from(entity)
    }

    @PutMapping("/os-releases/{id}")
    @Transactional
    fun updateOsRelease(
        @PathVariable id: UUID,
        @RequestHeader(value = "X-Operator", defaultValue = "admin") operator: String,
        @RequestBody body: OsReleaseDto
    ): OsReleaseDto {
        val entity = osReleaseRepository.findById(id)
            .orElseThrow { ApiException(HttpStatus.NOT_FOUND, ErrorCodes.NOT_FOUND, "os release not found") }
        val before = OsReleaseDto.from(entity)
        entity.family = body.family
        entity.version = body.version
        entity.arch = body.arch
        entity.codename = body.codename
        entity.eolDate = body.eolDate
        entity.enabled = body.enabled
        entity.updatedAt = Instant.now()
        afterWrite(operator, "update-os-release", "os_release/$id", before, body)
        return OsReleaseDto.from(entity)
    }

    @DeleteMapping("/os-releases/{id}")
    @Transactional
    fun deleteOsRelease(
        @PathVariable id: UUID,
        @RequestHeader(value = "X-Operator", defaultValue = "admin") operator: String
    ) {
        osReleaseRepository.deleteById(id)
        afterWrite(operator, "delete-os-release", "os_release/$id")
    }

    @GetMapping("/software-versions")
    fun softwareVersions(@RequestParam(required = false) osReleaseId: UUID?): List<SoftwareVersionDto> =
        softwareVersionRepository.findAll()
            .filter { osReleaseId == null || it.osRelease.id == osReleaseId }
            .map { it.toDto() }

    @PostMapping("/software-versions")
    @Transactional
    fun createSoftwareVersion(
        @RequestHeader(value = "X-Operator", defaultValue = "admin") operator: String,
        @RequestBody body: SoftwareVersionDto
    ): SoftwareVersionDto {
        val software = softwareRepository.findByKey(body.softwareKey)
            ?: softwareRepository.save(Software(id = UUID.randomUUID(), key = body.softwareKey, displayName = body.softwareKey))
        val osRelease = osReleaseRepository.findById(UUID.fromString(body.osReleaseId))
            .orElseThrow { ApiException(HttpStatus.NOT_FOUND, ErrorCodes.NOT_FOUND, "os release not found") }
        val entity = softwareVersionRepository.save(
            SoftwareVersion(
                id = UUID.randomUUID(),
                software = software,
                osRelease = osRelease,
                version = body.version,
                method = body.method,
                source = body.source,
                packageName = body.packageName,
                vendor = body.vendor,
                notes = body.notes,
                published = body.published,
                createdAt = Instant.now(),
                updatedAt = Instant.now()
            )
        )
        afterWrite(operator, "create-software-version", "software_version/${entity.id}", body)
        return entity.toDto()
    }

    @PutMapping("/software-versions/{id}")
    @Transactional
    fun updateSoftwareVersion(
        @PathVariable id: UUID,
        @RequestHeader(value = "X-Operator", defaultValue = "admin") operator: String,
        @RequestBody body: SoftwareVersionDto
    ): SoftwareVersionDto {
        val entity = softwareVersionRepository.findById(id)
            .orElseThrow { ApiException(HttpStatus.NOT_FOUND, ErrorCodes.NOT_FOUND, "software version not found") }
        val before = entity.toDto()
        entity.version = body.version
        entity.method = body.method
        entity.source = body.source
        entity.packageName = body.packageName
        entity.vendor = body.vendor
        entity.notes = body.notes
        entity.published = body.published
        entity.updatedAt = Instant.now()
        afterWrite(operator, "update-software-version", "software_version/$id", before, body)
        return entity.toDto()
    }

    @DeleteMapping("/software-versions/{id}")
    @Transactional
    fun deleteSoftwareVersion(
        @PathVariable id: UUID,
        @RequestHeader(value = "X-Operator", defaultValue = "admin") operator: String
    ) {
        softwareVersionRepository.deleteById(id)
        afterWrite(operator, "delete-software-version", "software_version/$id")
    }

    /** 版本映射批量导出：与 import 对称，OS 用 family/version/arch 定位（不依赖 osReleaseId）。 */
    @GetMapping("/software-versions/export")
    fun exportSoftwareVersions(): List<Map<String, Any?>> =
        softwareVersionRepository.findAll().map { sv ->
            mapOf(
                "softwareKey" to sv.software.key,
                "osFamily" to sv.osRelease.family,
                "osVersion" to sv.osRelease.version,
                "arch" to sv.osRelease.arch,
                "version" to sv.version,
                "method" to sv.method,
                "source" to sv.source,
                "packageName" to sv.packageName,
                "vendor" to sv.vendor,
                "notes" to sv.notes,
                "published" to sv.published
            )
        }

    /**
     * 版本映射批量导入（upsert）：按 osRelease(family/version/arch) + softwareKey + version 定位，
     * 已存在则更新字段，不存在则创建。OS 不存在时报错，避免静默产生无法匹配的映射。
     */
    @PostMapping("/software-versions/import")
    @Transactional
    fun importSoftwareVersions(
        @RequestHeader(value = "X-Operator", defaultValue = "admin") operator: String,
        @RequestBody rows: List<Map<String, Any>>
    ): Map<String, Any?> {
        if (rows.size > 5000) {
            throw ApiException(HttpStatus.BAD_REQUEST, ErrorCodes.VALIDATION, "单次导入最多 5000 行")
        }
        var created = 0
        var updated = 0
        for (row in rows) {
            val softwareKey = row["softwareKey"]?.toString()?.trim().orEmpty()
            val family = row["osFamily"]?.toString()?.trim().orEmpty()
            val osVersion = row["osVersion"]?.toString()?.trim().orEmpty()
            val arch = row["arch"]?.toString()?.trim().orEmpty()
            val version = row["version"]?.toString()?.trim().orEmpty()
            val method = row["method"]?.toString()?.trim().orEmpty()
            val source = row["source"]?.toString()?.trim().orEmpty()
            if (softwareKey.isEmpty() || family.isEmpty() || osVersion.isEmpty() || arch.isEmpty()
                || version.isEmpty() || method.isEmpty() || source.isEmpty()
            ) {
                throw ApiException(
                    HttpStatus.BAD_REQUEST,
                    ErrorCodes.VALIDATION,
                    "缺少必填字段 softwareKey/osFamily/osVersion/arch/version/method/source"
                )
            }
            val osRelease = osReleaseRepository.findByFamilyAndVersionAndArch(family, osVersion, arch)
                ?: throw ApiException(
                    HttpStatus.NOT_FOUND,
                    ErrorCodes.NOT_FOUND,
                    "OS 不存在：$family $osVersion $arch（请先在 OS 矩阵中创建后重新导入）"
                )
            val software = softwareRepository.findByKey(softwareKey)
                ?: softwareRepository.save(
                    dev.knoshop.server.domain.entity.Software(id = UUID.randomUUID(), key = softwareKey, displayName = softwareKey)
                )
            val existing = softwareVersionRepository.findByOsReleaseIdAndSoftwareIdAndVersion(
                osRelease.id!!, software.id!!, version
            )
            if (existing != null) {
                existing.method = method
                existing.source = source
                existing.packageName = row["packageName"]?.toString()
                existing.vendor = row["vendor"]?.toString()
                existing.notes = row["notes"]?.toString()
                existing.published = row["published"] as? Boolean ?: existing.published
                existing.updatedAt = Instant.now()
                updated += 1
            } else {
                softwareVersionRepository.save(
                    SoftwareVersion(
                        id = UUID.randomUUID(),
                        software = software,
                        osRelease = osRelease,
                        version = version,
                        method = method,
                        source = source,
                        packageName = row["packageName"]?.toString(),
                        vendor = row["vendor"]?.toString(),
                        notes = row["notes"]?.toString(),
                        published = row["published"] as? Boolean ?: true,
                        createdAt = Instant.now(),
                        updatedAt = Instant.now()
                    )
                )
                created += 1
            }
        }
        val summary = mapOf("total" to rows.size, "created" to created, "updated" to updated)
        afterWrite(operator, "import-software-versions", "software_version", after = summary)
        return summary
    }

    @GetMapping("/packs")
    fun packs() = packRepository.findAll().map {
        mapOf(
            "id" to it.id.toString(),
            "code" to it.code,
            "name" to it.name,
            "description" to it.description,
            "enabled" to it.enabled
        )
    }

    @PostMapping("/packs")
    @Transactional
    fun createPack(
        @RequestHeader(value = "X-Operator", defaultValue = "admin") operator: String,
        @RequestBody body: Map<String, Any>
    ): Map<String, Any?> {
        val entity = packRepository.save(
            Pack(
                id = UUID.randomUUID(),
                code = body["code"]?.toString().orEmpty(),
                name = body["name"]?.toString().orEmpty(),
                description = body["description"]?.toString(),
                enabled = body["enabled"] as? Boolean ?: true
            )
        )
        afterWrite(operator, "create-pack", "pack/${entity.id}", body)
        return mapOf("id" to entity.id.toString(), "code" to entity.code, "name" to entity.name)
    }

    @PutMapping("/packs/{id}/enabled")
    @Transactional
    fun togglePack(
        @PathVariable id: UUID,
        @RequestParam enabled: Boolean,
        @RequestHeader(value = "X-Operator", defaultValue = "admin") operator: String
    ): Map<String, Any?> {
        val entity = packRepository.findById(id)
            .orElseThrow { ApiException(HttpStatus.NOT_FOUND, ErrorCodes.NOT_FOUND, "pack not found") }
        entity.enabled = enabled
        afterWrite(operator, "toggle-pack", "pack/$id", after = mapOf("enabled" to enabled))
        return mapOf("id" to id.toString(), "enabled" to enabled)
    }

    @PutMapping("/packs/{id}")
    @Transactional
    fun updatePack(
        @PathVariable id: UUID,
        @RequestHeader(value = "X-Operator", defaultValue = "admin") operator: String,
        @RequestBody body: Map<String, Any>
    ): Map<String, Any?> {
        val entity = packRepository.findById(id)
            .orElseThrow { ApiException(HttpStatus.NOT_FOUND, ErrorCodes.NOT_FOUND, "pack not found") }
        val code = body["code"]?.toString()?.trim().orEmpty()
        val name = body["name"]?.toString()?.trim().orEmpty()
        if (!Regex("^[a-z0-9][a-z0-9-]{1,63}$").matches(code)) {
            throw ApiException(HttpStatus.BAD_REQUEST, ErrorCodes.VALIDATION, "pack code must match ^[a-z0-9][a-z0-9-]{1,63}$")
        }
        if (name.isEmpty()) {
            throw ApiException(HttpStatus.BAD_REQUEST, ErrorCodes.VALIDATION, "pack name is required")
        }
        val duplicate = packRepository.findByCode(code)
        if (duplicate != null && duplicate.id != id) {
            throw ApiException(HttpStatus.CONFLICT, ErrorCodes.CONFLICT, "pack code already exists: $code")
        }
        val before = mapOf(
            "code" to entity.code, "name" to entity.name,
            "description" to entity.description, "enabled" to entity.enabled
        )
        entity.code = code
        entity.name = name
        entity.description = body["description"]?.toString()
        entity.enabled = body["enabled"] as? Boolean ?: entity.enabled
        val after = mapOf(
            "code" to entity.code, "name" to entity.name,
            "description" to entity.description, "enabled" to entity.enabled
        )
        afterWrite(operator, "update-pack", "pack/$id", before, after)
        return mapOf(
            "id" to id.toString(), "code" to entity.code, "name" to entity.name,
            "description" to entity.description, "enabled" to entity.enabled
        )
    }

    @DeleteMapping("/packs/{id}")
    @Transactional
    fun deletePack(
        @PathVariable id: UUID,
        @RequestHeader(value = "X-Operator", defaultValue = "admin") operator: String
    ) {
        val entity = packRepository.findById(id)
            .orElseThrow { ApiException(HttpStatus.NOT_FOUND, ErrorCodes.NOT_FOUND, "pack not found") }
        // 先清关联脚本与包内软件项，再删包，避免悬挂引用破坏解析
        val scripts = scriptRepository.findAllByPackId(entity.id!!)
        scriptRepository.deleteAll(scripts)
        val items = packItemRepository.findAllByPackIdOrderBySortOrderAsc(entity.id!!)
        packItemRepository.deleteAll(items)
        packRepository.delete(entity)
        afterWrite(operator, "delete-pack", "pack/$id", before = mapOf("code" to entity.code, "scripts" to scripts.size, "items" to items.size))
    }

    @GetMapping("/scripts")
    fun scripts(@RequestParam packCode: String): List<Map<String, Any?>> {
        val pack = packRepository.findByCode(packCode)
            ?: throw ApiException(HttpStatus.NOT_FOUND, ErrorCodes.NOT_FOUND, "pack not found")
        return scriptRepository.findAllByPackId(pack.id!!).map {
            mapOf(
                "id" to it.id.toString(),
                "repo" to it.repo,
                "ref" to it.ref,
                "path" to it.path,
                "sha256" to it.sha256,
                "publishedAt" to it.publishedAt
            )
        }
    }

    @PostMapping("/scripts")
    @Transactional
    fun createScript(
        @RequestHeader(value = "X-Operator", defaultValue = "admin") operator: String,
        @RequestBody body: Map<String, Any>
    ): Map<String, Any?> {
        val pack = packRepository.findByCode(body["packCode"]?.toString().orEmpty())
            ?: throw ApiException(HttpStatus.NOT_FOUND, ErrorCodes.NOT_FOUND, "pack not found")
        val ref = body["ref"]?.toString().orEmpty()
        if (!Regex("^[0-9a-f]{40}$").matches(ref) && !Regex("^v?\\d+\\.\\d+\\.\\d+.*$").matches(ref)) {
            throw ApiException(HttpStatus.BAD_REQUEST, ErrorCodes.VALIDATION, "script ref must be a tag or commit sha")
        }
        val entity = scriptRepository.save(
            Script(
                id = UUID.randomUUID(),
                pack = pack,
                repo = body["repo"]?.toString().orEmpty(),
                ref = ref,
                path = body["path"]?.toString().orEmpty(),
                sha256 = body["sha256"]?.toString().orEmpty(),
                publishedAt = if (body["published"] as? Boolean == true) Instant.now() else null
            )
        )
        afterWrite(operator, "create-script", "script/${entity.id}", body)
        return mapOf("id" to entity.id.toString(), "ref" to entity.ref, "sha256" to entity.sha256)
    }

    @PostMapping("/resolve/test")
    fun resolveTest(@RequestBody body: ResolveTestRequest) =
        resolveService.resolve(
            ResolveRequestDto(body.osFamily, body.osVersion, body.arch, body.packCode, body.overrides)
        )

    @GetMapping("/audit-logs")
    fun auditLogs(@RequestParam(defaultValue = "0") page: Int, @RequestParam(defaultValue = "50") size: Int) =
        auditLogRepository.findAllByOrderByTsDesc(PageRequest.of(page, size)).map { AuditLogDto.from(it) }

    private fun afterWrite(
        operator: String,
        action: String,
        target: String,
        before: Any? = null,
        after: Any? = null
    ) {
        auditService.record(operator, action, target, before, after)
        resolveService.invalidate()
    }

    private fun SoftwareVersion.toDto() = SoftwareVersionDto(
        id = id.toString(),
        softwareKey = software.key,
        osReleaseId = osRelease.id!!.toString(),
        version = version,
        method = method,
        source = source,
        packageName = packageName,
        vendor = vendor,
        notes = notes,
        published = published
    )
}
