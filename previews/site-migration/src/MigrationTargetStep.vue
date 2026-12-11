<script setup lang="ts">
import { formatBytes, GiB, savedHosts, type TargetServerConfig, type testTarget } from './migration'
const props = defineProps<{
  target: TargetServerConfig
  size: number
  connection: ReturnType<typeof testTarget> | null
  testing: boolean
}>()
const emit = defineEmits<{ test: [] }>()

function changeProtocol() {
  const { target } = props
  target.port = target.protocol === 'ssh' ? 22 : 443
  target.authType = target.protocol === 'ssh' ? 'saved_host' : 'password'
  target.credential = ''
}
</script>

<template>
  <section class="surface">
    <div class="section-heading"><h2>配置迁移目标</h2></div>
    <div class="segments" aria-label="迁移方式">
      <button
        type="button"
        :aria-pressed="target.mode === 'direct_ssh'"
        @click="target.mode = 'direct_ssh'"
      >
        直连目标服务器
      </button>
      <button
        type="button"
        :aria-pressed="target.mode === 'archive_package'"
        @click="target.mode = 'archive_package'"
      >
        导出离线迁移包
      </button>
    </div>
    <form v-if="target.mode === 'direct_ssh'" class="target-grid" @submit.prevent="emit('test')">
      <label
        >连接方式<select v-model="target.protocol" @change="changeProtocol">
          <option value="ssh">SSH</option>
          <option value="api">面板 API</option>
        </select></label
      >
      <label
        >认证方式<select v-model="target.authType" @change="target.credential = ''">
          <option v-if="target.protocol === 'ssh'" value="saved_host">已保存目标机档案</option>
          <option value="password">{{ target.protocol === 'api' ? 'API 密钥' : '密码' }}</option>
          <option v-if="target.protocol === 'ssh'" value="key">SSH 私钥</option>
        </select></label
      >
      <label v-if="target.authType === 'saved_host'"
        >目标机档案<select v-model="target.savedHost" aria-label="目标机档案">
          <option v-for="profile in savedHosts" :key="profile.value" :value="profile.value">
            {{ profile.label }}
          </option>
        </select></label
      >
      <label v-else
        >目标主机地址<input v-model.trim="target.host" placeholder="IP 或域名" required
      /></label>
      <label
        >端口<input v-model.number="target.port" type="number" min="1" max="65535" required
      /></label>
      <label v-if="target.protocol === 'ssh' && target.authType !== 'saved_host'"
        >SSH 用户<input v-model.trim="target.username" required
      /></label>
      <label v-if="target.authType === 'password'"
        >{{ target.protocol === 'api' ? 'API 密钥' : '密码'
        }}<input
          v-model="target.credential"
          type="password"
          autocomplete="off"
          placeholder="输入任意演示值"
          required
      /></label>
      <label v-if="target.authType === 'key'" class="full-row"
        >SSH 私钥<textarea
          v-model="target.credential"
          placeholder="输入任意演示值"
          autocomplete="off"
          rows="3"
          required
        />
      </label>
      <div class="full-row">
        <button class="primary" :disabled="testing">{{ testing ? '正在测试…' : '测试连接' }}</button>
      </div>
    </form>
    <div v-else class="target-grid">
      <label
        >迁移包存放目录<input v-model.trim="target.packageOutputDir" placeholder="/www/backup/migration"
      /></label>
      <label
        >预估源站文件体积<output>{{ formatBytes(size) }}</output></label
      >
      <p class="notice full-row">执行后可下载可重导入的示例清单，SHA-256 按下载内容计算。</p>
    </div>
    <div
      v-if="connection && target.mode === 'direct_ssh'"
      class="notice"
      :class="connection.pass ? 'success' : 'error'"
      role="status"
    >
      <strong>{{ connection.pass ? '连接通过' : '连接失败' }}</strong>
      <span>{{ connection.detail }}</span>
      <span v-if="connection.pass">可用磁盘 {{ formatBytes(connection.disk * GiB) }}</span>
    </div>
  </section>
</template>
