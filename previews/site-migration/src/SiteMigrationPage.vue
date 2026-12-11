<script setup lang="ts">
import { computed, nextTick, onUnmounted, reactive, ref, watch } from 'vue'
import MigrationSourceStep from './MigrationSourceStep.vue'
import MigrationTargetStep from './MigrationTargetStep.vue'
import MigrationTaskPanel from './MigrationTaskPanel.vue'
import {
  contentItems,
  defaultOptions,
  defaultTarget,
  demoSites,
  formatBytes,
  GiB,
  hasContent,
  readHistory,
  savedHosts,
  stages,
  taskLabels,
  testTarget,
  validateArchive,
  type ContentKey,
  type LogLevel,
  type MigratableSite,
  type MigrationTaskRecord,
  type PreflightCheckItem,
  type PreviewArchive,
  type SiteResult,
  type SourceMode,
} from './migration'

const steps = ['选择源站', '配置目标', '预检与冲突处理', '执行与校验']
const history = ref(readHistory())
const view = ref<'wizard' | 'history'>('wizard')
const step = ref(0)
const sourceMode = ref<SourceMode>('local')
const sites = ref(demoSites)
const requestedSite = new URLSearchParams(window.location.search).get('site')
const selected = ref(
  requestedSite
    ? demoSites
        .filter((site) => site.domain === requestedSite || site.id === requestedSite)
        .map((site) => site.id)
    : [],
)
const overrides = ref<Record<string, Partial<Record<ContentKey, boolean>>>>({})
const availableContent = ref<PreviewArchive['content'] | null>(null)
const options = reactive(defaultOptions())
const target = reactive(defaultTarget())
const packageName = ref('')
const sourceMessage = ref('')
const sourceError = ref('')
const connection = ref<ReturnType<typeof testTarget> | null>(null)
const testing = ref(false)
const checked = ref(false)
const stage = ref(0)
const current = ref<MigrationTaskRecord | null>(null)
const expandedTask = ref<MigrationTaskRecord | null>(null)
const historyFilter = ref('')
const feedback = ref('')
const dialog = ref<HTMLDialogElement>()
const modalTitle = ref('')
const modalBody = ref('')
const adjustSite = ref<MigratableSite | null>(null)
const editItems = ref<Partial<Record<ContentKey, boolean>>>({})
const confirmLabel = ref('')
let action: (() => void) | undefined
let timer: number | undefined
let checkTimer: number | undefined
let sourceRevision = 0
let connectionRevision = 0
let startedAt = 0

const picked = computed(() => sites.value.filter((site) => selected.value.includes(site.id)))
function contentFor(site: MigratableSite, key: ContentKey) {
  return (
    hasContent(site, key) &&
    (!availableContent.value || availableContent.value[site.id]?.includes(key)) &&
    (overrides.value[site.id]?.[key] ?? options[key])
  )
}
const size = computed(() =>
  picked.value.reduce((sum, site) => sum + (contentFor(site, 'includeFiles') ? site.sizeBytes : 0), 0),
)
const hasPlan = computed(
  () =>
    picked.value.length > 0 &&
    picked.value.every((site) => contentItems.some((item) => contentFor(site, item.key))),
)
const running = computed(() => current.value?.status === 'running')
const direct = computed(() => target.mode === 'direct_ssh')
const importToLocal = computed(() => sourceMode.value !== 'local')
const conflicts = computed(() =>
  direct.value
    ? picked.value.filter((site) => site.id === 'shop' && contentFor(site, 'includeSiteConfig'))
    : [],
)
const incompatible = computed(() =>
  direct.value
    ? picked.value.filter((site) => site.runtime === 'PHP 8.2' && contentFor(site, 'includeSiteConfig'))
    : [],
)
const targetReady = computed(
  () =>
    importToLocal.value ||
    (direct.value ? connection.value?.pass : target.packageOutputDir.startsWith('/')),
)
const targetLabel = computed(() =>
  importToLocal.value
    ? '本机目标环境'
    : direct.value
      ? (connection.value?.host ?? '目标服务器')
      : target.packageOutputDir,
)
const sourceLabel = computed(
  () => ({ local: '本机', remote: '远程源机', package: '导入归档' })[sourceMode.value],
)
const planChecks = computed<PreflightCheckItem[]>(() => {
  const disk = !direct.value ? 64 : importToLocal.value ? 32 : (connection.value?.disk ?? 0)
  const required = size.value * 1.25 + 0.125 * GiB
  const checks: PreflightCheckItem[] = [
    {
      id: 'disk',
      title: '目标磁盘空间',
      status: disk * GiB >= required ? 'pass' : 'error',
      detail: `可用 ${formatBytes(disk * GiB)}，含缓冲至少需要 ${formatBytes(required)}`,
    },
    {
      id: 'web',
      title: 'Web 服务与运行环境',
      status: incompatible.value.length ? 'warn' : 'pass',
      detail: incompatible.value.length
        ? '目标缺少 PHP 8.2，迁移时模拟安装同版本或映射到指定版本。'
        : '示例环境满足所选站点要求。',
    },
    {
      id: 'domain',
      title: '域名与站点目录',
      status: conflicts.value.length ? 'warn' : 'pass',
      detail: conflicts.value.length
        ? `${conflicts.value.map((site) => site.domain).join('、')} 已存在，执行时按下方策略处理。`
        : '所选域名和目录无冲突。',
    },
    {
      id: 'ssl',
      title: 'SSL 证书与文件路径',
      status: 'pass',
      detail: picked.value.some((site) => contentFor(site, 'includeSsl'))
        ? '示例证书在有效期内，关联路径可读取。'
        : '当前计划未选取证书文件。',
    },
  ]
  return checks
})
const nextAllowed = computed(() =>
  step.value === 0
    ? hasPlan.value
    : step.value === 1
      ? Boolean(targetReady.value)
      : checked.value && !planChecks.value.some((check) => check.status === 'error'),
)
const records = computed(() =>
  [...(running.value && current.value ? [current.value] : []), ...history.value].filter(
    (task) => !historyFilter.value || task.status === historyFilter.value,
  ),
)
const completed = computed(() =>
  history.value.filter((task) => ['success', 'partial_failed', 'failed'].includes(task.status)),
)
const successRate = computed(() =>
  completed.value.length
    ? `${Math.round((completed.value.filter((task) => task.status === 'success').length / completed.value.length) * 100)}%`
    : '—',
)
const averageTime = computed(() =>
  completed.value.length
    ? `${Math.round(completed.value.reduce((sum, task) => sum + task.durationSec, 0) / completed.value.length)} 秒`
    : '—',
)
const checkLabels = { pass: '通过', warn: '警告', error: '阻塞' }

watch(target, () => {
  connectionRevision++
  connection.value = null
  testing.value = false
  checked.value = false
})
watch(
  history,
  (records) => {
    try {
      localStorage.setItem('yzpanel-migration-preview-v1', JSON.stringify(records))
    } catch {
      feedback.value = '浏览器存储不可用。本次历史仍可在当前页面查看。'
    }
  },
  { deep: true },
)
onUnmounted(() => {
  window.clearInterval(timer)
  window.clearTimeout(checkTimer)
})

function changeSource(value: SourceMode) {
  if (sourceMode.value === value) return
  sourceRevision++
  sourceMode.value = value
  sites.value = value === 'local' ? demoSites : []
  selected.value = []
  overrides.value = {}
  availableContent.value = null
  packageName.value = ''
  sourceError.value = ''
  sourceMessage.value = ''
  checked.value = false
  if (value !== 'local') target.mode = 'direct_ssh'
}

function readRemote(address: string, key: string) {
  sourceError.value = ''
  sourceMessage.value = ''
  try {
    const parsed = new URL(address)
    if (
      !['https:', 'http:'].includes(parsed.protocol) ||
      parsed.username ||
      parsed.password ||
      !key.trim()
    )
      throw new Error()
    sites.value = demoSites.map((site) => ({
      ...site,
      id: site.id,
      rootPath: '/srv/sites/' + site.domain,
    }))
    selected.value = []
    sourceMessage.value = '已载入远程源机示例站点清单。'
  } catch {
    sites.value = []
    selected.value = []
    sourceError.value = '请输入 HTTP(S) 面板地址和示例密钥。'
  }
}

function useArchive(data: PreviewArchive, name: string) {
  sites.value = data.sites
  selected.value = data.sites.map((site) => site.id)
  overrides.value = {}
  availableContent.value = data.content ?? null
  if (data.content)
    overrides.value = Object.fromEntries(
      Object.entries(data.content).map(([id, keys]) => [
        id,
        Object.fromEntries((keys ?? []).map((key) => [key, true])),
      ]),
    )
  if (data.excludePatterns) options.excludePatterns = data.excludePatterns
  packageName.value = name
  sourceMessage.value = '归档清单已载入。'
  sourceError.value = ''
}

async function loadFile(file: File) {
  const revision = ++sourceRevision
  packageName.value = ''
  sourceMessage.value = ''
  sourceError.value = ''
  sites.value = []
  selected.value = []
  overrides.value = {}
  availableContent.value = null
  try {
    if (file.size > 1024 * 1024) throw new Error('演示归档清单不能超过 1 MB。')
    const data = validateArchive(JSON.parse(await file.text()))
    if (revision === sourceRevision) useArchive(data, file.name)
  } catch (error) {
    if (revision === sourceRevision)
      sourceError.value =
        error instanceof SyntaxError
          ? '归档清单不是有效的 JSON。'
          : error instanceof Error
            ? error.message
            : '无法读取归档清单。'
  }
}

function sampleArchive() {
  sourceRevision++
  useArchive(
    {
      type: 'yzpanel-migration-preview-v1',
      sites: [demoSites[0]],
      excludePatterns: ['runtime/cache', '*.log'],
    },
    '示例迁移归档',
  )
}

function checkConnection() {
  window.clearTimeout(checkTimer)
  const revision = ++connectionRevision
  const result = testTarget(target)
  testing.value = true
  connection.value = null
  checkTimer = window.setTimeout(() => {
    if (revision !== connectionRevision) return
    connection.value = result
    testing.value = false
  }, 450)
}

function advance() {
  if (!nextAllowed.value || step.value >= 3) return
  if (step.value === 1) checked.value = false
  step.value++
}

function ask(title: string, body: string, label?: string, callback?: () => void) {
  adjustSite.value = null
  modalTitle.value = title
  modalBody.value = body
  confirmLabel.value = label ?? ''
  action = callback
  dialog.value?.showModal()
}

function adjust(site: MigratableSite) {
  ask('调整站点迁移内容', site.domain, '保存站点设置', () => {
    overrides.value = { ...overrides.value, [site.id]: { ...editItems.value } }
  })
  adjustSite.value = site
  editItems.value = { ...overrides.value[site.id] }
}

function confirm() {
  dialog.value?.close()
  action?.()
  action = undefined
}

function updateLog(level: LogLevel, message: string) {
  current.value?.logs.push({
    time: new Date().toLocaleTimeString('zh-CN', { hour12: false }),
    level,
    message,
  })
}

function plannedResults(): SiteResult[] {
  return picked.value.map((site) => {
    const base = { domain: site.domain, rootPath: site.rootPath }
    if (conflicts.value.includes(site) && options.conflictPolicy === 'skip') {
      return { ...base, state: 'skipped', detail: '目标站点已有相同域名，按策略跳过。' }
    }
    if (direct.value && connection.value?.host === '198.51.100.42' && site.id === 'api') {
      return { ...base, state: 'failed', detail: '模拟健康检查返回 502。请检查反向代理目标。' }
    }
    return {
      ...base,
      state: 'success',
      detail: !direct.value
        ? '已写入示例归档清单。'
        : '配置语法通过，目标目录就绪。请切换 DNS 前验证站点访问。',
    }
  })
}

async function finish(task: MigrationTaskRecord) {
  task.results = plannedResults()
  task.durationSec = Math.max(1, Math.round((Date.now() - startedAt) / 1000))
  if (task.mode === 'archive_package') {
    const archive: PreviewArchive = {
      type: 'yzpanel-migration-preview-v1',
      sites: picked.value,
      content: Object.fromEntries(
        picked.value.map((site) => [
          site.id,
          contentItems.filter((item) => contentFor(site, item.key)).map((item) => item.key),
        ]),
      ),
      excludePatterns: options.excludePatterns,
    }
    const payload = JSON.stringify(archive, null, 2)
    task.archivePayload = payload
    task.archived = true
    try {
      const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(payload))
      task.archivedHash = Array.from(new Uint8Array(hash), (byte) =>
        byte.toString(16).padStart(2, '0'),
      ).join('')
    } catch {
      updateLog('warn', '当前浏览器无法计算示例清单的 SHA-256。')
    }
  }
  const failed = task.results.filter((result) => result.state === 'failed').length
  task.status = failed === task.results.length ? 'failed' : failed ? 'partial_failed' : 'success'
  task.rollbackAvailable =
    direct.value &&
    options.conflictPolicy === 'backup_overwrite' &&
    conflicts.value.some((site) =>
      task.results.some((result) => result.domain === site.domain && result.state === 'success'),
    )
  for (const result of task.results) {
    updateLog(
      result.state === 'success' ? 'info' : result.state === 'skipped' ? 'warn' : 'error',
      `${result.domain} · ${result.detail}`,
    )
  }
  history.value.unshift(task)
}

function startTask() {
  if (
    step.value !== 3 ||
    !hasPlan.value ||
    !checked.value ||
    !targetReady.value ||
    running.value ||
    planChecks.value.some((check) => check.status === 'error')
  )
    return
  startedAt = Date.now()
  stage.value = 0
  current.value = {
    taskId: `MIG-${startedAt.toString(36).toUpperCase()}`,
    createdAt: new Date(startedAt).toISOString(),
    mode: target.mode,
    sourceLabel: sourceLabel.value,
    targetLabel: targetLabel.value,
    siteCount: picked.value.length,
    totalSizeBytes: size.value,
    status: 'running',
    durationSec: 0,
    logs: [],
    results: [],
    siteDomains: picked.value.map((site) => site.domain),
    completedStages: 0,
  }
  updateLog('info', `模拟任务开始。目标 ${targetLabel.value}，已选 ${picked.value.length} 个站点。`)
  if (options.excludePatterns.length)
    updateLog('info', `文件排除：${options.excludePatterns.join('、')}`)
  if (conflicts.value.length) {
    const strategy = {
      skip: '跳过同名站点',
      overwrite: '覆盖配置与文件',
      backup_overwrite: '备份旧站后覆盖',
    }
    updateLog('warn', `检测到同名站点。已选策略：${strategy[options.conflictPolicy]}。`)
  }
  if (incompatible.value.length)
    updateLog(
      'warn',
      options.runtimePolicy === 'map'
        ? `将不匹配的 PHP 运行环境映射到 ${options.mappedRuntime}。`
        : '模拟补齐源站要求的 PHP 运行环境。',
    )
  timer = window.setInterval(() => {
    const task = current.value
    if (!task || task.status !== 'running') return
    const labels = direct.value
      ? stages
      : ['读取站点清单', '写入归档清单', '汇总所选配置', '校验归档格式', '生成校验信息']
    updateLog('info', `${labels[stage.value]}完成。`)
    stage.value++
    task.completedStages = stage.value
    if (stage.value === stages.length) {
      window.clearInterval(timer)
      if (direct.value) {
        updateLog(
          'info',
          options.reloadWebServerAfter ? '已模拟重载 Web 服务。' : '已跳过 Web 服务重载。',
        )
        if (options.renewSslAfter) updateLog('info', '已模拟 SSL 申请 / 续签校验。')
        updateLog('info', options.keepSourceSite ? '源站按计划保留。' : '仅记录源站清理选项。')
      }
      void finish(task)
    }
  }, 700)
}

function cancelTask() {
  if (!current.value || !running.value || stage.value === stages.length) return
  window.clearInterval(timer)
  updateLog('warn', '操作员取消了演示迁移。')
  current.value.status = 'canceled'
  current.value.durationSec = Math.max(1, Math.round((Date.now() - startedAt) / 1000))
  history.value.unshift(current.value)
}

function resetWizard(domains: string[] = []) {
  if (running.value) return
  changeSource('local')
  current.value = null
  step.value = 0
  checked.value = false
  selected.value = demoSites.filter((site) => domains.includes(site.domain)).map((site) => site.id)
  overrides.value = {}
  Object.assign(options, defaultOptions())
  Object.assign(target, defaultTarget())
  view.value = 'wizard'
}

function retry(task: MigrationTaskRecord) {
  const domains =
    task.status === 'partial_failed'
      ? task.results.filter((result) => result.state === 'failed').map((result) => result.domain)
      : (task.siteDomains ?? task.results.map((result) => result.domain))
  resetWizard(domains)
  if (task.sourceLabel === '远程源机' || task.sourceLabel === '导入归档') {
    changeSource(task.sourceLabel === '远程源机' ? 'remote' : 'package')
    feedback.value = '重新载入原迁移源，再选站点并运行预检。'
    return
  }
  target.mode = task.mode
  if (task.mode === 'archive_package') target.packageOutputDir = task.targetLabel
  if (task.mode === 'direct_ssh' && task.sourceLabel === '本机') {
    target.host = task.targetLabel
    if (savedHosts.some((host) => host.value === task.targetLabel)) target.savedHost = task.targetLabel
    else target.authType = 'password'
  }
  feedback.value = '请复核站点和目标设置，再次执行预检。'
}

function rollback(task: MigrationTaskRecord) {
  ask('确认回滚', `模拟恢复任务 ${task.taskId} 覆盖前的站点备份。`, '回滚', () => {
    task.status = 'rolled_back'
    task.rollbackAvailable = false
    task.logs.push({
      time: new Date().toLocaleTimeString('zh-CN'),
      level: 'warn',
      message: '已模拟从覆盖前的站点备份恢复。',
    })
  })
}

function removeTask(task: MigrationTaskRecord) {
  ask('删除任务记录', `删除 ${task.taskId} 的浏览器历史记录及随附示例清单。`, '删除记录', () => {
    history.value = history.value.filter((item) => item.taskId !== task.taskId)
  })
}

function downloadArchive(task: MigrationTaskRecord) {
  const payload = task.archivePayload
  if (!payload) return
  const url = URL.createObjectURL(new Blob([payload], { type: 'application/json' }))
  const link = document.createElement('a')
  link.href = url
  link.download = task.taskId + '.yzmigration.json'
  link.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

function archiveCleanup(task: MigrationTaskRecord) {
  ask('清理示例归档', `清理 ${task.taskId} 的示例归档。迁移历史仍可查看。`, '清理归档', () => {
    task.archivePayload = undefined
    task.archived = false
    task.archivedHash = undefined
  })
}

async function showView(next: 'wizard' | 'history') {
  view.value = next
  await nextTick()
  document.querySelector<HTMLElement>(next === 'wizard' ? '#wizard-title' : '#history-title')?.focus()
}
</script>

<template>
  <header class="app-header">
    <div class="brand"><span class="brand-symbol" aria-hidden="true">▰</span> YZPanel</div>
    <span class="demo-state"><i></i> 演示环境</span>
  </header>
  <main class="app-content">
    <div class="page-heading">
      <span class="breadcrumb">网站管理 <span aria-hidden="true">/</span> 网站迁移</span>
      <h1>一键迁移网站与配置</h1>
    </div>
    <nav class="mode-bar" aria-label="迁移工作区">
      <button type="button" :aria-pressed="view === 'wizard'" @click="showView('wizard')">
        一键迁移向导
      </button>
      <button type="button" :aria-pressed="view === 'history'" @click="showView('history')">
        迁移记录与历史任务
      </button>
      <span class="muted mode-note">网站文件、数据库与 Web 配置</span>
    </nav>
    <p v-if="feedback" role="status" class="notice">{{ feedback }}</p>

    <template v-if="view === 'wizard'">
      <h2 id="wizard-title" class="sr-only" tabindex="-1">一键迁移向导</h2>
      <ol class="steps" aria-label="迁移步骤">
        <li
          v-for="(label, index) in steps"
          :key="label"
          :aria-current="step === index ? 'step' : undefined"
          :class="{ done: step > index, active: step === index }"
        >
          <button type="button" :disabled="index >= step || !!current" @click="step = index">
            <span>{{ step > index ? '✓' : index + 1 }}</span
            >{{ label }}
          </button>
        </li>
      </ol>
      <MigrationSourceStep
        v-if="step === 0"
        :mode="sourceMode"
        :sites="sites"
        :selected="selected"
        :options="options"
        :overrides="overrides"
        :available-content="availableContent"
        :package-name="packageName"
        :source-message="sourceMessage"
        :source-error="sourceError"
        @mode="changeSource"
        @selection="selected = $event"
        @remote="readRemote"
        @file="loadFile"
        @sample="sampleArchive"
        @adjust="adjust"
      />

      <template v-if="step === 1">
        <section v-if="importToLocal" class="surface">
          <h2>导入本机目标环境</h2>
          <p class="muted">{{ sourceLabel }} → 本机。预检使用面板示例环境和源站清单。</p>
        </section>
        <MigrationTargetStep
          v-else
          :target="target"
          :size="size"
          :connection="connection"
          :testing="testing"
          @test="checkConnection"
        />
      </template>

      <div v-if="step === 2" class="workspace-grid preflight">
        <section class="surface">
          <div class="section-heading">
            <h2>环境预检</h2>
            <button type="button" class="primary" @click="checked = true">
              {{ checked ? '重新预检' : '运行预检' }}
            </button>
          </div>
          <ul v-if="checked" class="checks">
            <li v-for="check in planChecks" :key="check.id">
              <strong>{{ check.title }}</strong
              ><span
                class="tag"
                :class="{
                  good: check.status === 'pass',
                  warn: check.status === 'warn',
                  bad: check.status === 'error',
                }"
                >{{ checkLabels[check.status] }}</span
              ><small>{{ check.detail }}</small>
            </li>
          </ul>
          <p v-else class="empty">运行预检后可查看磁盘、运行环境、站点冲突和证书状态。</p>
        </section>
        <section class="surface">
          <h2>迁移与冲突策略</h2>
          <label class="block-label"
            >同名站点已存在时<select v-model="options.conflictPolicy" :disabled="!direct">
              <option value="skip">跳过</option>
              <option value="overwrite">覆盖配置与文件</option>
              <option value="backup_overwrite">备份旧站点后覆盖</option>
            </select></label
          >
          <label class="block-label"
            >运行环境版本不一致时<select v-model="options.runtimePolicy" :disabled="!direct">
              <option value="match">自动匹配同版本</option>
              <option value="map">映射到指定版本</option>
            </select></label
          >
          <label v-if="options.runtimePolicy === 'map'" class="block-label"
            >目标运行环境<select v-model="options.mappedRuntime">
              <option>PHP 8.3</option>
              <option>PHP 8.4</option>
            </select></label
          >
          <div class="checkbox-list">
            <label
              ><input v-model="options.reloadWebServerAfter" type="checkbox" :disabled="!direct" />
              自动重载 Web 服务</label
            ><label
              ><input v-model="options.renewSslAfter" type="checkbox" :disabled="!direct" /> 自动申请 /
              续签 SSL 校验</label
            ><label><input v-model="options.keepSourceSite" type="checkbox" /> 保留源站</label>
          </div>
        </section>
      </div>

      <template v-if="step === 3">
        <section v-if="!current" class="surface">
          <div class="section-heading">
            <h2>确认迁移计划</h2>
            <span class="tag good">预检完成</span>
          </div>
          <dl class="summary-grid">
            <div>
              <dt>迁移方向</dt>
              <dd>{{ sourceLabel }} → {{ targetLabel }}</dd>
            </div>
            <div>
              <dt>站点数量</dt>
              <dd>{{ picked.length }} 个</dd>
            </div>
            <div>
              <dt>预计文件体积</dt>
              <dd>{{ formatBytes(size) }}</dd>
            </div>
          </dl>
          <p class="muted">开始后将展示模拟执行日志和每站结果。</p>
        </section>
        <MigrationTaskPanel
          v-else
          :task="current"
          :stage="stage"
          @site="ask('目标站点配置', $event.domain + ' · ' + $event.rootPath + ' · ' + $event.detail)"
        />
        <section v-if="current && !running" class="surface row end-buttons">
          <button v-if="current.archivePayload" type="button" @click="downloadArchive(current)">
            下载示例归档
          </button>
          <button
            v-if="current.results.some((result) => result.state === 'failed')"
            type="button"
            @click="retry(current)"
          >
            失败项重试
          </button>
          <button type="button" @click="showView('history')">查看历史记录</button>
          <button type="button" class="primary" @click="resetWizard()">新建迁移</button>
        </section>
      </template>

      <footer v-if="!current || running" class="wizard-footer">
        <span class="muted">已选 {{ picked.length }} 站 · 预计 {{ formatBytes(size) }}</span>
        <div class="row">
          <button v-if="step > 0 && !current" type="button" @click="step--">上一步</button>
          <button
            v-if="step < 3"
            type="button"
            class="primary"
            :disabled="!nextAllowed"
            @click="advance"
          >
            下一步
          </button>
          <button
            v-else-if="running"
            type="button"
            class="danger"
            :disabled="stage === stages.length"
            @click="ask('取消迁移', '结束当前演示任务并保留日志。', '取消迁移', cancelTask)"
          >
            取消迁移
          </button>
          <button
            v-else
            type="button"
            class="primary"
            @click="
              ask(
                '开始迁移',
                '将对已选 ' + picked.length + ' 个站点模拟执行迁移。目标 ' + targetLabel + '。',
                '确认开始',
                startTask,
              )
            "
          >
            一键开始迁移
          </button>
        </div>
      </footer>
    </template>

    <section v-else class="surface">
      <div class="section-heading">
        <h2 id="history-title" tabindex="-1">迁移记录</h2>
        <select v-model="historyFilter" aria-label="任务状态">
          <option value="">全部状态</option>
          <option v-for="(label, value) in taskLabels" :key="value" :value="value">{{ label }}</option>
        </select>
      </div>
      <dl class="summary-grid">
        <div>
          <dt>历史任务</dt>
          <dd>{{ history.length }}</dd>
        </div>
        <div>
          <dt>成功率</dt>
          <dd>{{ successRate }}</dd>
        </div>
        <div>
          <dt>平均耗时</dt>
          <dd>{{ averageTime }}</dd>
        </div>
      </dl>
      <div class="table-scroll">
        <table>
          <thead>
            <tr>
              <th>任务 ID / 时间</th>
              <th>迁移方向</th>
              <th>站点</th>
              <th>总大小</th>
              <th>状态</th>
              <th>耗时</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="task in records" :key="task.taskId">
              <td>
                <strong class="mono">{{ task.taskId }}</strong
                ><small>{{ new Date(task.createdAt).toLocaleString('zh-CN') }}</small>
              </td>
              <td>{{ task.sourceLabel }} → {{ task.targetLabel }}</td>
              <td>{{ task.siteCount }}</td>
              <td class="nowrap">{{ formatBytes(task.totalSizeBytes) }}</td>
              <td>
                <span
                  class="tag"
                  :class="
                    task.status === 'success' ? 'good' : task.status.includes('failed') ? 'bad' : ''
                  "
                  >{{ taskLabels[task.status] }}</span
                >
              </td>
              <td class="nowrap">{{ task.durationSec }} 秒</td>
              <td>
                <div class="row wrap">
                  <button type="button" class="text-button" @click="expandedTask = task">
                    查看日志
                  </button>
                  <button
                    v-if="task.status !== 'running'"
                    type="button"
                    class="text-button"
                    :disabled="running"
                    @click="retry(task)"
                  >
                    重新执行
                  </button>
                  <button
                    v-if="task.rollbackAvailable"
                    type="button"
                    class="text-button"
                    @click="rollback(task)"
                  >
                    回滚
                  </button>
                  <button
                    v-if="task.archivePayload"
                    type="button"
                    class="text-button"
                    @click="downloadArchive(task)"
                  >
                    下载归档
                  </button>
                  <button
                    v-if="task.archived"
                    type="button"
                    class="text-button danger"
                    @click="archiveCleanup(task)"
                  >
                    清理归档
                  </button>
                  <button
                    v-if="task.status !== 'running'"
                    type="button"
                    class="text-button danger"
                    @click="removeTask(task)"
                  >
                    删除记录
                  </button>
                </div>
              </td>
            </tr>
            <tr v-if="!records.length">
              <td colspan="7" class="empty">暂无符合条件的迁移任务</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
  </main>

  <MigrationTaskPanel
    v-if="expandedTask"
    drawer
    :task="expandedTask"
    :stage="expandedTask.completedStages ?? stages.length"
    @close="expandedTask = null"
    @site="ask('目标站点配置', $event.domain + ' · ' + $event.rootPath + ' · ' + $event.detail)"
  />

  <dialog ref="dialog" class="dialog" aria-labelledby="modal-title">
    <div class="section-heading">
      <h2 id="modal-title">{{ modalTitle }}</h2>
      <button type="button" class="icon-button" aria-label="关闭对话框" @click="dialog?.close()">
        ×
      </button>
    </div>
    <p>{{ modalBody }}</p>
    <div v-if="adjustSite" class="checkbox-list">
      <label v-for="{ key, title } in contentItems" :key="key"
        ><input
          type="checkbox"
          :checked="editItems[key] ?? options[key]"
          :disabled="
            !hasContent(adjustSite, key) ||
            (!!availableContent && !availableContent[adjustSite.id]?.includes(key))
          "
          @change="editItems[key] = ($event.target as HTMLInputElement).checked"
        />
        {{ title }}</label
      >
    </div>
    <div class="row end-buttons">
      <button type="button" @click="dialog?.close()">{{ confirmLabel ? '取消' : '关闭' }}</button
      ><button v-if="confirmLabel" type="button" class="primary" @click="confirm">
        {{ confirmLabel }}
      </button>
    </div>
  </dialog>
</template>
