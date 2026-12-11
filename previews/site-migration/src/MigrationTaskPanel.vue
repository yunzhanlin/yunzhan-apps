<script setup lang="ts">
import { computed, nextTick, onMounted, ref, watch } from 'vue'
import {
  logLabels,
  stages,
  taskLabels,
  type LogLevel,
  type MigrationTaskRecord,
  type SiteResult,
} from './migration'

const props = defineProps<{ task: MigrationTaskRecord; stage: number; drawer?: boolean }>()
const emit = defineEmits<{ close: []; site: [result: SiteResult] }>()
const filter = ref<LogLevel | ''>('')
const autoScroll = ref(true)
const consoleBox = ref<HTMLElement>()
const drawerBox = ref<HTMLDialogElement>()
const notice = ref('')
const labels = computed(() =>
  props.task.mode === 'direct_ssh'
    ? stages
    : ['读取站点清单', '写入归档清单', '汇总所选配置', '校验归档格式', '生成校验信息'],
)
const logs = computed(() => props.task.logs.filter((log) => !filter.value || log.level === filter.value))
const logText = computed(() =>
  logs.value.map((log) => `[${log.time}] [${logLabels[log.level]}] ${log.message}`).join('\n'),
)
const counts = computed(() =>
  props.task.results.reduce(
    (result, site) => {
      result[site.state]++
      return result
    },
    { success: 0, failed: 0, skipped: 0 },
  ),
)
const title = computed(() => (props.drawer ? '迁移任务 ' + props.task.taskId : '执行进度'))
onMounted(() => {
  if (props.drawer) drawerBox.value?.showModal()
})
watch([logs, autoScroll], async () => {
  if (!autoScroll.value) return
  await nextTick()
  if (consoleBox.value) consoleBox.value.scrollTop = consoleBox.value.scrollHeight
})

async function copy() {
  try {
    await navigator.clipboard.writeText(logText.value)
    notice.value = '已复制当前筛选的日志。'
  } catch {
    notice.value = '浏览器未授予剪贴板权限。可使用导出日志。'
  }
}

function download() {
  const url = URL.createObjectURL(new Blob([logText.value + '\n'], { type: 'text/plain;charset=utf-8' }))
  const link = document.createElement('a')
  link.href = url
  link.download = props.task.taskId + '.log'
  link.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}
</script>

<template>
  <component
    :is="drawer ? 'dialog' : 'section'"
    :ref="
      (element: unknown) => {
        if (drawer) drawerBox = element as HTMLDialogElement
      }
    "
    :class="drawer ? 'task-drawer' : 'surface'"
    :aria-label="title"
    @close="emit('close')"
  >
    <div class="section-heading">
      <h2>{{ title }}</h2>
      <div class="row">
        <span
          class="tag"
          :class="task.status === 'success' ? 'good' : task.status.includes('failed') ? 'bad' : ''"
          >{{ taskLabels[task.status] }}</span
        >
        <button
          v-if="drawer"
          type="button"
          class="icon-button"
          aria-label="关闭日志抽屉"
          @click="drawerBox?.close()"
        >
          ×
        </button>
      </div>
    </div>
    <div class="progress-row">
      <progress :value="stage" :max="stages.length" aria-label="迁移进度" /><span class="mono"
        >{{ Math.round((stage / stages.length) * 100) }}%</span
      >
    </div>
    <ol class="phase-list">
      <li
        v-for="(phase, index) in labels"
        :key="phase"
        :class="{ done: index < stage, active: index === stage && task.status === 'running' }"
      >
        {{ index + 1 }}. {{ phase }}
      </li>
    </ol>
    <div class="section-heading console-heading">
      <h3>任务日志</h3>
      <div class="row wrap">
        <select v-model="filter" aria-label="日志级别">
          <option value="">全部级别</option>
          <option v-for="(label, level) in logLabels" :key="level" :value="level">{{ label }}</option>
        </select>
        <label class="inline-check"><input v-model="autoScroll" type="checkbox" /> 自动滚动</label>
        <button type="button" :disabled="!logs.length" @click="copy">复制日志</button>
        <button type="button" :disabled="!logs.length" @click="download">导出日志</button>
      </div>
    </div>
    <p v-if="notice" role="status" class="muted">{{ notice }}</p>
    <div ref="consoleBox" class="console" tabindex="0" aria-label="任务日志输出">
      <p v-for="(log, index) in logs" :key="index" :class="log.level">
        <span>{{ log.time }}</span> <b>{{ logLabels[log.level] }}</b> {{ log.message }}
      </p>
      <p v-if="!logs.length">没有符合条件的日志。</p>
    </div>
    <template v-if="task.results.length">
      <div class="section-heading console-heading">
        <h3>迁移结果</h3>
        <span class="muted"
          >成功 {{ counts.success }} · 失败 {{ counts.failed }} · 跳过 {{ counts.skipped }}</span
        >
      </div>
      <div class="table-scroll">
        <table>
          <thead>
            <tr>
              <th>站点</th>
              <th>校验与结果</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="site in task.results" :key="site.domain">
              <td>
                <strong>{{ site.domain }}</strong>
              </td>
              <td>{{ site.detail }}</td>
              <td>
                <button
                  v-if="site.state === 'success' && task.mode === 'direct_ssh'"
                  class="text-button"
                  type="button"
                  @click="emit('site', site)"
                >
                  目标站点配置</button
                ><span v-else>—</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </template>
    <p v-if="task.archivedHash" class="checksum">
      <strong>SHA-256</strong> <code>{{ task.archivedHash }}</code>
    </p>
  </component>
</template>
