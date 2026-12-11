export type SourceMode = 'local' | 'remote' | 'package'
export type MigrationMode = 'direct_ssh' | 'archive_package'
export type ConflictPolicy = 'skip' | 'overwrite' | 'backup_overwrite'
export type TaskStatus = 'running' | 'success' | 'partial_failed' | 'failed' | 'canceled' | 'rolled_back'
export type LogLevel = 'info' | 'warn' | 'error'
export type ContentKey =
  | 'includeFiles'
  | 'includeSiteConfig'
  | 'includeRewrite'
  | 'includeSsl'
  | 'includeProxyAndEnv'
  | 'includeDatabase'

export interface MigratableSite {
  id: string
  domain: string
  domains: string[]
  rootPath: string
  sizeBytes: number
  runtime: string
  sslEnabled: boolean
  hasRewrite: boolean
  hasProxy: boolean
  dbName?: string
}

export interface MigrationOptions extends Record<ContentKey, boolean> {
  excludePatterns: string[]
  conflictPolicy: ConflictPolicy
  runtimePolicy: 'match' | 'map'
  mappedRuntime: string
  reloadWebServerAfter: boolean
  renewSslAfter: boolean
  keepSourceSite: boolean
}

export interface TargetServerConfig {
  mode: MigrationMode
  protocol: 'ssh' | 'api'
  host: string
  port: number
  authType: 'password' | 'key' | 'saved_host'
  username: string
  credential: string
  savedHost: string
  packageOutputDir: string
}

export interface PreflightCheckItem {
  id: string
  title: string
  status: 'pass' | 'warn' | 'error'
  detail: string
}

export interface LogEntry {
  time: string
  level: LogLevel
  message: string
}

export interface SiteResult {
  domain: string
  rootPath: string
  state: 'success' | 'failed' | 'skipped'
  detail: string
}

export interface MigrationTaskRecord {
  taskId: string
  createdAt: string
  mode: MigrationMode
  sourceLabel: string
  targetLabel: string
  siteCount: number
  totalSizeBytes: number
  status: TaskStatus
  durationSec: number
  logs: LogEntry[]
  results: SiteResult[]
  siteDomains?: string[]
  completedStages?: number
  archivePayload?: string
  archived?: boolean
  archivedHash?: string
  rollbackAvailable?: boolean
}

export interface PreviewArchive {
  type: 'yzpanel-migration-preview-v1'
  sites: MigratableSite[]
  content?: Partial<Record<string, ContentKey[]>>
  excludePatterns?: string[]
}

export const GiB = 1024 ** 3
export const MiB = 1024 ** 2

export const demoSites: MigratableSite[] = [
  {
    id: 'shop',
    domain: 'shop.example.com',
    domains: ['www.shop.example.com'],
    rootPath: '/www/wwwroot/shop.example.com',
    sizeBytes: 2.4 * GiB,
    runtime: 'PHP 8.2',
    sslEnabled: true,
    hasRewrite: true,
    hasProxy: false,
    dbName: 'shop',
  },
  {
    id: 'docs',
    domain: 'docs.example.com',
    domains: [],
    rootPath: '/www/wwwroot/docs.example.com',
    sizeBytes: 380 * MiB,
    runtime: '静态',
    sslEnabled: true,
    hasRewrite: false,
    hasProxy: false,
  },
  {
    id: 'api',
    domain: 'api.example.com',
    domains: ['api-v2.example.com'],
    rootPath: '/www/wwwroot/api.example.com',
    sizeBytes: 640 * MiB,
    runtime: '反代 / Node.js',
    sslEnabled: true,
    hasRewrite: false,
    hasProxy: true,
  },
  {
    id: 'blog',
    domain: 'blog.example.com',
    domains: [],
    rootPath: '/www/wwwroot/blog.example.com',
    sizeBytes: 1.2 * GiB,
    runtime: 'PHP 8.3',
    sslEnabled: false,
    hasRewrite: true,
    hasProxy: false,
    dbName: 'blog',
  },
]

export const contentItems: { key: ContentKey; title: string }[] = [
  { key: 'includeFiles', title: '网站根目录文件' },
  { key: 'includeSiteConfig', title: 'Nginx / Apache 站点配置' },
  { key: 'includeRewrite', title: '伪静态规则' },
  { key: 'includeSsl', title: 'SSL 证书与私钥' },
  { key: 'includeProxyAndEnv', title: '反向代理、环境变量及额外配置' },
  { key: 'includeDatabase', title: '关联数据库' },
]

export const stages = [
  '打包 / 同步站点文件',
  '传输 / 解压迁移包',
  '写入配置与证书',
  '校验配置语法',
  '重载与健康检查',
]

export const savedHosts = [
  { value: '192.0.2.24', label: '测试服务器 · 东京', disk: 56 },
  { value: '203.0.113.10', label: '小磁盘样例 · 仅 512 MB', disk: 0.5 },
  { value: '198.51.100.71', label: '连接失败样例', disk: 0 },
  { value: '198.51.100.42', label: '反代健康检查失败样例', disk: 24 },
]

export const taskLabels: Record<TaskStatus, string> = {
  running: '进行中',
  success: '已完成',
  partial_failed: '部分失败',
  failed: '失败',
  canceled: '已取消',
  rolled_back: '已回滚',
}

export const logLabels: Record<LogLevel, string> = { info: '信息', warn: '警告', error: '错误' }

export function defaultOptions(): MigrationOptions {
  return {
    includeFiles: true,
    includeSiteConfig: true,
    includeRewrite: true,
    includeSsl: true,
    includeProxyAndEnv: true,
    includeDatabase: false,
    excludePatterns: ['runtime/cache', '*.log'],
    conflictPolicy: 'backup_overwrite',
    runtimePolicy: 'match',
    mappedRuntime: 'PHP 8.3',
    reloadWebServerAfter: true,
    renewSslAfter: false,
    keepSourceSite: true,
  }
}

export function defaultTarget(): TargetServerConfig {
  return {
    mode: 'direct_ssh',
    protocol: 'ssh',
    host: '',
    port: 22,
    authType: 'saved_host',
    username: 'root',
    credential: '',
    savedHost: savedHosts[0].value,
    packageOutputDir: '/www/backup/migration',
  }
}

export function hasContent(site: MigratableSite, key: ContentKey) {
  switch (key) {
    case 'includeRewrite':
      return site.hasRewrite
    case 'includeSsl':
      return site.sslEnabled
    case 'includeProxyAndEnv':
      return site.hasProxy
    case 'includeDatabase':
      return Boolean(site.dbName)
    default:
      return true
  }
}

export function formatBytes(bytes: number) {
  if (bytes >= GiB) return `${(bytes / GiB).toFixed(2)} GB`
  if (bytes >= MiB) return `${Math.round(bytes / MiB)} MB`
  if (bytes >= 1024) return `${Math.round(bytes / 1024)} KB`
  return `${Math.round(bytes)} B`
}

export function validHost(value: string) {
  return (
    (/^\[?[a-f\d:]+\]?$/i.test(value) && value.includes(':')) ||
    /^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(value)
  )
}

export function testTarget(target: TargetServerConfig) {
  const host = target.authType === 'saved_host' ? target.savedHost : target.host.trim()
  if (!validHost(host) || !Number.isInteger(target.port) || target.port < 1 || target.port > 65535) {
    return { pass: false, host, disk: 0, detail: '请输入有效主机地址和 1–65535 范围内的端口。' }
  }
  if (
    target.authType !== 'saved_host' &&
    (!target.credential.trim() || (target.protocol === 'ssh' && !target.username.trim()))
  ) {
    return { pass: false, host, disk: 0, detail: '请填写连接测试所需的认证信息。' }
  }
  const disk = savedHosts.find((item) => item.value === host)?.disk ?? 48
  return {
    pass: disk > 0,
    host,
    disk,
    detail: disk > 0 ? 'Debian 12 · Nginx 1.26 · PHP 8.3' : '模拟连接超时。请更换目标服务器后重试。',
  }
}

export function validateArchive(value: unknown): PreviewArchive {
  const data = value as PreviewArchive | null
  if (
    !data ||
    data.type !== 'yzpanel-migration-preview-v1' ||
    !Array.isArray(data.sites) ||
    !data.sites.length ||
    data.sites.length > 100
  ) {
    throw new Error('请选择有效的 YZPanel 迁移预览归档。')
  }
  const ids = new Set<string>()
  for (const site of data.sites) {
    if (
      !site ||
      typeof site.id !== 'string' ||
      !site.id ||
      ids.has(site.id) ||
      typeof site.domain !== 'string' ||
      !validHost(site.domain) ||
      !Array.isArray(site.domains) ||
      site.domains.some((domain) => typeof domain !== 'string' || !validHost(domain)) ||
      typeof site.rootPath !== 'string' ||
      !site.rootPath.startsWith('/') ||
      !Number.isFinite(site.sizeBytes) ||
      site.sizeBytes < 0 ||
      typeof site.runtime !== 'string' ||
      [site.sslEnabled, site.hasRewrite, site.hasProxy].some((v) => typeof v !== 'boolean') ||
      (site.dbName !== undefined && typeof site.dbName !== 'string')
    ) {
      throw new Error('归档的站点清单不完整或包含重复站点。')
    }
    ids.add(site.id)
  }
  if (
    data.content !== undefined &&
    (!data.content ||
      typeof data.content !== 'object' ||
      Array.isArray(data.content) ||
      Object.entries(data.content).some(
        ([id, keys]) =>
          !ids.has(id) ||
          !Array.isArray(keys) ||
          keys.some((key) => !contentItems.some((item) => item.key === key)),
      ))
  ) {
    throw new Error('归档的迁移内容清单无效。')
  }
  if (
    data.excludePatterns !== undefined &&
    (!Array.isArray(data.excludePatterns) ||
      data.excludePatterns.some((pattern) => typeof pattern !== 'string'))
  ) {
    throw new Error('归档的排除规则无效。')
  }
  const content = data.content ? Object.fromEntries(Object.entries(data.content)) : undefined
  return { type: data.type, sites: data.sites, content, excludePatterns: data.excludePatterns }
}

export function readHistory(): MigrationTaskRecord[] {
  try {
    const saved = localStorage.getItem('yzpanel-migration-preview-v1')
    if (saved === null)
      return [
        {
          taskId: 'MIG-DEMO-01',
          createdAt: new Date(Date.now() - 86400000).toISOString(),
          mode: 'direct_ssh',
          sourceLabel: '本机',
          targetLabel: '192.0.2.24',
          siteCount: 1,
          totalSizeBytes: demoSites[1].sizeBytes,
          status: 'success',
          durationSec: 12,
          siteDomains: [demoSites[1].domain],
          completedStages: stages.length,
          logs: [
            {
              time: '10:10:12',
              level: 'info',
              message: 'docs.example.com · 示例迁移完成，目标目录就绪。',
            },
          ],
          results: [
            {
              domain: demoSites[1].domain,
              rootPath: demoSites[1].rootPath,
              state: 'success',
              detail: '配置语法通过，目标目录就绪。',
            },
          ],
        },
      ]
    const data = JSON.parse(saved)
    return Array.isArray(data) ? data : []
  } catch {
    return []
  }
}
