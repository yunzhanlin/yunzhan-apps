<script setup lang="ts">
import { computed, ref } from 'vue'
import {
  contentItems,
  formatBytes,
  hasContent,
  type ContentKey,
  type MigratableSite,
  type MigrationOptions,
  type SourceMode,
  type PreviewArchive,
} from './migration'

const props = defineProps<{
  mode: SourceMode
  sites: MigratableSite[]
  selected: string[]
  options: MigrationOptions
  overrides: Record<string, Partial<Record<ContentKey, boolean>>>
  availableContent: PreviewArchive['content'] | null
  packageName: string
  sourceMessage: string
  sourceError: string
}>()
const emit = defineEmits<{
  mode: [value: SourceMode]
  selection: [value: string[]]
  remote: [address: string, key: string]
  file: [file: File]
  sample: []
  adjust: [site: MigratableSite]
}>()
const search = ref('')
const runtime = ref('')
const remoteAddress = ref('')
const remoteKey = ref('')
const visible = computed(() =>
  props.sites.filter(
    (site) =>
      (!runtime.value || site.runtime.includes(runtime.value)) &&
      [site.domain, ...site.domains].some((domain) =>
        domain.toLowerCase().includes(search.value.trim().toLowerCase()),
      ),
  ),
)
const selectedVisible = computed(
  () => visible.value.filter((site) => props.selected.includes(site.id)).length,
)
function selectSite(id: string) {
  emit(
    'selection',
    props.selected.includes(id) ? props.selected.filter((item) => item !== id) : [...props.selected, id],
  )
}
function selectVisible(invert = false) {
  const ids = new Set(visible.value.map((site) => site.id))
  const outside = props.selected.filter((id) => !ids.has(id))
  const inside = invert
    ? [...ids].filter((id) => !props.selected.includes(id))
    : selectedVisible.value === ids.size
      ? []
      : [...ids]
  emit('selection', [...outside, ...inside])
}
function submitRemote() {
  emit('remote', remoteAddress.value, remoteKey.value)
  remoteKey.value = ''
}

function pickFile(event: Event) {
  const input = event.target as HTMLInputElement
  if (input.files?.[0]) emit('file', input.files[0])
  input.value = ''
}
function summary(site: MigratableSite) {
  const count = contentItems.filter(
    ({ key }) =>
      hasContent(site, key) &&
      (!props.availableContent || props.availableContent[site.id]?.includes(key)) &&
      (props.overrides[site.id]?.[key] ?? props.options[key]),
  ).length
  return count ? `${count} 项内容` : '未选内容'
}
</script>

<template>
  <section class="surface">
    <div class="section-heading"><h2>选择迁移来源</h2></div>
    <div class="segments" aria-label="迁移来源">
      <button
        v-for="choice in [
          ['local', '本机站点'],
          ['remote', '远程源机'],
          ['package', '导入迁移包'],
        ] as const"
        :key="choice[0]"
        type="button"
        :aria-pressed="mode === choice[0]"
        @click="emit('mode', choice[0])"
      >
        {{ choice[1] }}
      </button>
    </div>
    <form v-if="mode === 'remote'" class="inline-form" @submit.prevent="submitRemote">
      <label
        >远端面板地址<input
          v-model.trim="remoteAddress"
          placeholder="https://source.example.com"
          required
      /></label>
      <label
        >面板密钥<input
          v-model="remoteKey"
          type="password"
          autocomplete="off"
          placeholder="输入任意演示密钥"
          required
      /></label>
      <button class="primary">读取站点清单</button>
    </form>
    <div v-if="mode === 'package'" class="inline-form">
      <label>迁移归档<input type="file" accept=".json,application/json" @change="pickFile" /></label>
      <button type="button" @click="emit('sample')">载入示例归档</button>
      <span v-if="packageName" class="tag good">{{ packageName }}</span>
    </div>
    <p v-if="sourceMessage" class="notice" role="status">{{ sourceMessage }}</p>
    <p v-if="sourceError" class="notice error" role="alert">{{ sourceError }}</p>
  </section>
  <div class="workspace-grid">
    <section class="surface">
      <div class="section-heading">
        <h2>选择站点</h2>
        <span class="muted">已选 {{ selected.length }} 个</span>
      </div>
      <div class="inline-form table-tools">
        <input v-model="search" aria-label="搜索域名" placeholder="搜索主域名或绑定域名" />
        <select v-model="runtime" aria-label="运行环境">
          <option value="">全部运行环境</option>
          <option>PHP</option>
          <option value="静态">静态站</option>
          <option value="反代">反向代理 / Node / Go</option>
        </select>
        <button type="button" :disabled="!visible.length" @click="selectVisible(true)">反选</button>
      </div>
      <div class="table-scroll">
        <table>
          <thead>
            <tr>
              <th>
                <input
                  type="checkbox"
                  aria-label="全选筛选结果"
                  :checked="visible.length > 0 && selectedVisible === visible.length"
                  :indeterminate.prop="selectedVisible > 0 && selectedVisible < visible.length"
                  :disabled="!visible.length"
                  @change="selectVisible()"
                />
              </th>
              <th>域名 / 根目录</th>
              <th>占用</th>
              <th>运行环境 / SSL</th>
              <th>迁移内容</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="site in visible" :key="site.id">
              <td>
                <input
                  type="checkbox"
                  :aria-label="'选择 ' + site.domain"
                  :checked="selected.includes(site.id)"
                  @change="selectSite(site.id)"
                />
              </td>
              <td>
                <strong>{{ site.domain }}</strong
                ><small v-if="site.domains.length">{{ site.domains.join('、') }}</small
                ><small class="mono">{{ site.rootPath }}</small>
              </td>
              <td class="mono nowrap">{{ formatBytes(site.sizeBytes) }}</td>
              <td>
                {{ site.runtime
                }}<small :class="site.sslEnabled ? 'positive' : ''">{{
                  site.sslEnabled ? 'SSL 已启用' : 'SSL 未启用'
                }}</small>
              </td>
              <td>
                <button type="button" class="text-button" @click="emit('adjust', site)">
                  {{ summary(site) }} · 调整
                </button>
              </td>
            </tr>
            <tr v-if="!visible.length">
              <td colspan="5" class="empty">
                {{ sites.length ? '没有符合筛选条件的站点' : '读取源站清单后可选择站点' }}
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
    <section class="surface">
      <div class="section-heading"><h2>默认迁移内容</h2></div>
      <div class="checkbox-list">
        <label v-for="{ key, title } in contentItems" :key="key"
          ><input v-model="options[key]" type="checkbox" /> {{ title }}</label
        >
      </div>
      <label class="block-label"
        >文件排除规则<textarea
          :value="options.excludePatterns.join('\n')"
          placeholder="每行一条规则"
          rows="3"
          @change="
            options.excludePatterns = ($event.target as HTMLTextAreaElement).value
              .split('\n')
              .map((line) => line.trim())
              .filter(Boolean)
          "
        />
      </label>
      <p class="muted short">单站可以覆盖此处设置。</p>
    </section>
  </div>
</template>
