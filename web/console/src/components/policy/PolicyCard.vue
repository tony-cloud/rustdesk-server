<template>
  <div class="space-y-5 text-gray-900">
    <div class="flex flex-wrap gap-1 rounded-lg border border-gray-200 bg-gray-50 p-1" :aria-label="t('policy.viewsLabel')">
      <button v-for="item in visibleTabs" :key="item.id" type="button" :disabled="busy"
        :aria-pressed="tab === item.id"
        :class="tab === item.id ? 'bg-white text-indigo-700 shadow-sm' : 'text-gray-600 hover:bg-white'"
        class="rounded-md px-4 py-2 text-sm font-medium"
        @click="openTab(item.id)">{{ t(item.labelKey) }}</button>
    </div>
    <div v-if="error" role="alert" class="flex flex-wrap items-center justify-between gap-3 rounded-md bg-red-50 px-4 py-3 text-sm text-red-800">
      <span>{{ error }}</span>
      <button v-if="conflict" type="button" class="font-semibold underline" :disabled="busy" @click="refresh">
        {{ t('policy.reloadCurrent') }}
      </button>
    </div>
    <p v-if="notice" role="status" class="rounded-md bg-green-50 px-4 py-3 text-sm text-green-800">{{ notice }}</p>
    <p v-if="!metadata && busy" role="status" class="text-sm text-gray-600">{{ t('policy.loading') }}</p>
    <button v-if="!metadata && error && !busy" class="secondary" type="button" @click="refresh">{{ t('policy.retry') }}</button>

    <PasswordPolicy v-if="tab === 'passwords'" />
    <template v-else-if="tab === 'remembered'">
      <RememberedTokens v-if="canManageTokens" />
    </template>
    <template v-else-if="metadata">
      <div v-if="tab === 'editor'" class="space-y-5">
        <div class="flex flex-wrap items-end gap-3 rounded-lg border border-gray-200 bg-white p-4">
          <label class="grid gap-1 text-sm font-medium">
            {{ t('policy.scopes.scope') }}
            <select v-model="kind" :disabled="busy" class="field" @change="selectScope">
              <option value="template">{{ t('policy.scopes.template') }}</option>
              <option value="global">{{ t('policy.scopes.global') }}</option>
              <option value="group">{{ t('policy.scopes.group') }}</option>
              <option value="device">{{ t('policy.scopes.device') }}</option>
            </select>
          </label>
          <label v-if="kind === 'template'" class="grid gap-1 text-sm font-medium">
            {{ t('policy.scopes.template') }}
            <select v-model="scopeId" :disabled="busy" class="field" @change="loadEditor">
              <option value="">{{ t('policy.scopes.selectTemplate') }}</option>
              <option v-for="item in templates" :key="item.id" :value="item.id">
                {{ item.name }}{{ item.is_default ? t('policy.scopes.defaultSuffix') : '' }}
              </option>
            </select>
          </label>
          <label v-if="kind === 'group'" class="grid gap-1 text-sm font-medium">
            {{ t('policy.scopes.group') }}
            <select v-model="scopeId" :disabled="busy" class="field" @change="loadEditor">
              <option value="">{{ t('policy.scopes.selectGroup') }}</option>
              <option v-for="group in groups" :key="group.id" :value="group.id">{{ group.name }}</option>
            </select>
          </label>
          <label v-if="kind === 'device'" class="min-w-56 flex-1 grid gap-1 text-sm font-medium">
            {{ t('policy.scopes.device') }}
            <select v-model="scopeId" :disabled="busy" class="field" @change="loadEditor">
              <option value="">{{ t('policy.scopes.selectDevice') }}</option>
              <option v-for="device in devices" :key="device.guid" :value="device.guid">{{ registrationLabel(device) }}</option>
            </select>
          </label>
          <div v-if="scope" class="ml-auto flex items-center gap-3 text-sm text-gray-600">
            <span v-if="selectedTemplate?.is_default" class="rounded-full bg-indigo-100 px-2.5 py-0.5 text-xs font-medium text-indigo-800">
              {{ t('policy.scopes.defaultBadge') }}
            </span>
            <span>{{ t('policy.scopes.revision', { rev: scope.revision }) }}</span>
            <button class="secondary" type="button" :disabled="busy || hasDraft" @click="loadEditor">{{ t('policy.scopes.refreshPreview') }}</button>
          </div>
        </div>
        <p v-if="kind === 'template' && !templates.length" class="text-sm text-gray-600">{{ t('policy.scopes.emptyTemplates') }}</p>
        <p v-if="kind === 'group' && !groups.length" class="text-sm text-gray-600">{{ t('policy.scopes.emptyGroups') }}</p>
        <p v-if="kind === 'device' && !devices.length" class="text-sm text-gray-600">{{ t('policy.scopes.emptyDevices') }}</p>

        <template v-if="scope">
          <PolicyEditor v-model="rules" class="policy-editor" :entries="metadata.catalog.entries" :groups="groups"
            :templates="templates" :inherited="scope.inherited" :scope="scope.scope" :busy="busy"
            :report="hasDraft ? null : scope.effective_report" />

          <div class="sticky bottom-0 z-10 flex flex-wrap items-center gap-3 rounded-lg border border-gray-200 bg-white p-3 shadow-sm">
            <button class="primary" type="button" :disabled="busy || conflict" @click="publish">
              {{ t('policy.publishBar.publish') }}
            </button>
            <button class="secondary" type="button" :disabled="busy || conflict" @click="clearPolicy">
              {{ t('policy.publishBar.clear') }}
            </button>
            <label class="secondary cursor-pointer focus-within:ring-2 focus-within:ring-indigo-500">
              {{ t('policy.publishBar.importJson') }}
              <input type="file" accept=".json,application/json" :disabled="busy" class="sr-only" @change="importRules" />
            </label>
            <button class="secondary" type="button" :disabled="busy" @click="exportRules">{{ t('policy.publishBar.exportJson') }}</button>
            <label class="ml-auto flex items-center gap-2 text-sm text-gray-700">
              <input v-model="requestRestartOnPublish" type="checkbox" :disabled="busy || conflict"
                class="rounded border-gray-300 text-indigo-600 focus:ring-indigo-500" />
              <span>{{ t('policy.publishBar.restartAfterApply') }}</span>
              <span v-if="restartRequiredCount > 0"
                class="rounded-full bg-amber-100 px-2 py-0.5 text-xs font-medium text-amber-800"
                :title="t('policy.publishBar.restartHint', { count: restartRequiredCount })">
                {{ t('policy.publishBar.restartHint', { count: restartRequiredCount }) }}
              </span>
            </label>
          </div>
          <details class="rounded-lg border border-gray-200 p-4">
            <summary class="cursor-pointer font-semibold">{{ t('policy.publishBar.restoreTitle') }}</summary>
            <p class="mt-2 text-sm text-gray-600">{{ t('policy.publishBar.restoreHelp') }}</p>
            <div class="mt-3 flex flex-wrap gap-2">
              <select v-model="restoreRevision" :aria-label="t('policy.publishBar.restoreSelectAria')" :disabled="busy" class="field">
                <option value="">{{ t('policy.publishBar.selectRevision') }}</option>
                <option v-for="version in scope.history" :key="version.revision" :value="version.revision">
                  {{ version.revision === '0'
                    ? t('policy.publishBar.noAssignments')
                    : t('policy.publishBar.revisionEntry', { rev: version.revision, actor: version.actor ?? '', time: time(version.at) }) }}
                </option>
              </select>
              <button class="secondary" type="button" :disabled="busy || conflict || !restoreRevision" @click="restore">
                {{ t('policy.publishBar.restoreButton') }}
              </button>
            </div>
          </details>
        </template>
      </div>

      <div v-else-if="tab === 'templates'" class="grid items-start gap-5 lg:grid-cols-2">
        <section class="space-y-3 rounded-lg border border-gray-200 p-4">
          <h2 class="text-lg font-semibold">{{ editingTemplate ? t('policy.templates.editTitle') : t('policy.templates.createTitle') }}</h2>
          <p class="text-sm text-gray-600">{{ t('policy.templates.intro') }}</p>
          <form class="space-y-3" @submit.prevent="saveTemplate">
            <label class="grid gap-1 text-sm font-medium">
              {{ t('policy.templates.name') }}
              <input v-model="templateName" type="text" required maxlength="80" class="field" :disabled="busy" />
            </label>
            <label class="grid gap-1 text-sm font-medium">
              {{ t('policy.templates.description') }}
              <input v-model="templateDescription" type="text" maxlength="500" class="field" :disabled="busy" />
            </label>
            <label v-if="!editingTemplate && templates.length" class="grid gap-1 text-sm font-medium">
              {{ t('policy.templates.copyFrom') }}
              <select v-model="cloneFromTemplateId" class="field" :disabled="busy">
                <option value="">{{ t('policy.templates.startEmpty') }}</option>
                <option v-for="item in templates" :key="item.id" :value="item.id">
                  {{ item.name }}{{ item.is_default ? t('policy.scopes.defaultSuffix') : '' }} ({{ t('policy.templates.ruleCount', { count: item.rule_count }) }})
                </option>
              </select>
            </label>
            <label class="flex items-center gap-2 text-sm font-medium">
              <input v-model="templateIsDefault" type="checkbox" :disabled="busy || editingTemplate?.is_default" class="rounded border-gray-300 text-indigo-600" />
              <span>{{ t('policy.templates.setAsDefault') }}</span>
            </label>
            <div class="flex flex-wrap gap-2">
              <button class="primary" type="submit" :disabled="busy || conflict || !templateName.trim()">
                {{ editingTemplate ? t('policy.templates.saveButton') : t('policy.templates.createButton') }}
              </button>
              <button v-if="editingTemplate" class="secondary" type="button" :disabled="busy" @click="editTemplate()">
                {{ t('common.cancel') }}
              </button>
            </div>
          </form>
        </section>

        <section class="space-y-3 rounded-lg border border-gray-200 p-4">
          <h2 class="text-lg font-semibold">{{ t('policy.templates.listTitle') }}</h2>
          <ul v-if="templates.length" class="divide-y divide-gray-100">
            <li v-for="item in templates" :key="item.id" class="space-y-2 py-3">
              <div class="flex flex-wrap items-start justify-between gap-2">
                <div class="min-w-0">
                  <div class="flex flex-wrap items-center gap-2">
                    <span class="break-words font-medium">{{ item.name }}</span>
                    <span v-if="item.is_default" class="rounded-full bg-indigo-100 px-2 py-0.5 text-xs font-medium text-indigo-800">
                      {{ t('policy.scopes.defaultTag') }}
                    </span>
                  </div>
                  <p v-if="item.description" class="mt-0.5 text-xs text-gray-600">{{ item.description }}</p>
                  <div class="mt-1 text-xs text-gray-600">
                    {{ t('policy.templates.settingAndClientCount', { rules: item.rule_count, devices: item.devices }) }}
                  </div>
                </div>
                <div class="flex flex-wrap gap-1.5">
                  <button class="primary" type="button" :disabled="busy" @click="openTemplateEditor(item)">{{ t('policy.templates.editSettings') }}</button>
                  <button v-if="!item.is_default" class="secondary" type="button" :disabled="busy || conflict" @click="makeDefaultTemplate(item)">
                    {{ t('policy.templates.setDefault') }}
                  </button>
                  <button class="secondary" type="button" :disabled="busy" @click="editTemplate(item)">{{ t('policy.templates.editInfo') }}</button>
                  <button v-if="!item.is_default" class="danger" type="button" :disabled="busy || conflict" @click="deleteTemplate(item)">
                    {{ t('common.delete') }}
                  </button>
                </div>
              </div>
            </li>
          </ul>
          <p v-else class="text-sm text-gray-600">{{ t('policy.templates.none') }}</p>
        </section>
      </div>

      <div v-else-if="tab === 'devices'" class="grid items-start gap-5 lg:grid-cols-2">
        <section class="space-y-3 rounded-lg border border-gray-200 p-4">
          <h2 class="text-lg font-semibold">{{ t('policy.devices.groupsTitle') }}</h2>
          <p class="text-sm text-gray-600">{{ t('policy.devices.groupsIntro') }}</p>
          <form class="flex flex-wrap items-end gap-2" @submit.prevent="saveGroup">
            <label class="grid flex-1 gap-1 text-sm font-medium">
              {{ editingGroup ? t('policy.devices.renameGroup') : t('policy.devices.newGroupName') }}
              <input v-model="groupName" type="text" required maxlength="80" class="field" :disabled="busy" />
            </label>
            <button class="primary" type="submit" :disabled="busy || conflict || !groupName.trim()">
              {{ editingGroup ? t('policy.devices.saveName') : t('policy.devices.createGroup') }}
            </button>
            <button v-if="editingGroup" class="secondary" type="button" :disabled="busy" @click="editGroup()">{{ t('common.cancel') }}</button>
          </form>
          <ul v-if="groups.length" class="divide-y divide-gray-100">
            <li v-for="group in groups" :key="group.id" class="flex flex-wrap items-center justify-between gap-2 py-2">
              <div class="min-w-0">
                <div class="break-words font-medium">{{ group.name }}</div>
                <div class="text-xs text-gray-600">{{ t('policy.devices.deviceCount', { count: group.devices }) }}</div>
              </div>
              <div class="flex gap-2">
                <button class="secondary" type="button" :disabled="busy" @click="editGroup(group)">{{ t('policy.devices.rename') }}</button>
                <button class="secondary" type="button" :disabled="busy || conflict" @click="deleteGroup(group)">{{ t('common.delete') }}</button>
              </div>
            </li>
          </ul>
          <p v-else class="text-sm text-gray-600">{{ t('policy.devices.noGroups') }}</p>
        </section>

        <section class="space-y-3 rounded-lg border border-gray-200 p-4">
          <h2 class="text-lg font-semibold">{{ t('policy.devices.enrollmentTitle') }}</h2>
          <p class="text-sm text-gray-600">{{ t('policy.devices.selectForEnrollment') }}</p>
          <div v-if="profileStore.isSystemAdmin" class="flex flex-wrap items-center justify-between gap-2">
            <label class="flex items-center gap-2 text-sm font-medium">
              <input v-model="pendingOnly" type="checkbox" :disabled="busy" @change="deviceInput = ''"
                class="rounded border-gray-300 text-indigo-600 focus:ring-indigo-500" />
              {{ t('devices.pendingDevices', { count: pendingCount }) }}
            </label>
            <button class="secondary" type="button" :disabled="busy" @click="refresh">{{ t('devices.refresh') }}</button>
          </div>
          <label v-if="profileStore.isSystemAdmin" class="grid gap-1 text-sm font-medium">
            {{ t('policy.devices.findRegistration') }}
            <input v-model.trim="deviceSearch" @input="deviceInput = ''" type="search" class="field" :disabled="busy" />
          </label>
          <label v-if="devices.length" class="grid gap-1 text-sm font-medium">
            {{ t('policy.devices.knownDevice') }}
            <select v-model="deviceInput" class="field" :disabled="busy" @change="loadDevice">
              <option value="">{{ t('policy.devices.enterGuid') }}</option>
              <option v-for="device in matchingDevices" :key="device.guid" :value="device.guid">{{ enrollmentLabel(device) }}</option>
            </select>
          </label>
          <p v-if="!matchingDevices.length && (pendingOnly || deviceSearch)" class="text-sm text-gray-600">{{ t('devices.noMatches') }}</p>
          <form class="flex flex-wrap items-end gap-2" @submit.prevent="loadDevice">
            <label class="grid flex-1 gap-1 text-sm font-medium">
              {{ t('policy.devices.deviceGuid') }}
              <input v-model.trim="deviceInput" type="text" required maxlength="344" spellcheck="false" class="field" :disabled="busy" />
            </label>
            <button class="secondary" type="submit" :disabled="busy || !deviceInput">{{ t('policy.devices.loadStatus') }}</button>
          </form>

          <template v-if="status && selectedGuid === deviceInput">
            <div class="rounded-md bg-gray-50 p-3 text-sm">
              <dl class="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-1">
                <dt class="text-gray-600">{{ t('policy.devices.deviceField') }}</dt><dd class="min-w-0 break-all font-mono text-xs">{{ selectedGuid }}</dd>
                <dt class="text-gray-600">{{ t('policy.devices.templateField') }}</dt><dd>{{ effectiveTemplateLabel }}</dd>
                <dt class="text-gray-600">{{ t('policy.devices.deliveryField') }}</dt><dd class="font-medium">{{ statusLabel }}</dd>
                <template v-if="status.enrollment">
                  <dt class="text-gray-600">{{ t('policy.devices.authorityField') }}</dt><dd class="break-all">{{ status.enrollment.authority }}</dd>
                  <dt class="text-gray-600">{{ t('policy.devices.platformField') }}</dt><dd>{{ platforms[status.enrollment.platform] ?? status.enrollment.platform }}</dd>
                  <dt class="text-gray-600">{{ t('policy.devices.fingerprintField') }}</dt><dd class="break-all font-mono text-xs">{{ status.enrollment.fingerprint }}</dd>
                  <dt class="text-gray-600">{{ t('policy.devices.targetRevField') }}</dt><dd>{{ status.enrollment.target_revision }}</dd>
                  <dt class="text-gray-600">{{ t('policy.devices.sentRevField') }}</dt><dd>{{ status.enrollment.delivered_revision ?? '—' }}</dd>
                  <dt class="text-gray-600">{{ t('policy.devices.receivedRevField') }}</dt><dd>{{ status.enrollment.applied_revision ?? '—' }}</dd>
                  <dt class="text-gray-600">{{ t('policy.devices.lastSyncField') }}</dt><dd>{{ time(status.enrollment.last_sync_at) }}</dd>
                  <dt class="text-gray-600">{{ t('policy.devices.restartField') }}</dt>
                  <dd>
                    <span v-if="status.enrollment.pending_restart" class="inline-flex rounded-full bg-amber-100 px-2 py-0.5 text-xs font-medium text-amber-800">
                      {{ t('policy.devices.restartPending') }}
                    </span>
                    <span v-else class="text-gray-500">{{ t('policy.devices.restartNone') }}</span>
                  </dd>
                  <template v-if="status.managed_password">
                    <dt class="text-gray-600">{{ t('policy.devices.managedPasswordField') }}</dt>
                    <dd class="flex flex-wrap items-center gap-1.5">
                      <span
                        v-if="status.managed_password.state === 'active'"
                        class="inline-flex rounded-full bg-emerald-100 px-2 py-0.5 text-xs font-medium text-emerald-800"
                      >
                        {{ t('policy.devices.managedPasswordActive') }}
                      </span>
                      <template v-else-if="profileStore.isSystemAdmin && (status.managed_password.state === 'unbound' || status.managed_password.state === 'not_issued')">
                        <span class="inline-flex rounded-full bg-slate-200 px-2 py-0.5 text-xs font-medium text-slate-700">
                          {{ t(status.managed_password.state === 'unbound' ? 'devices.passwordUnbound' : 'devices.passwordNotIssued') }}
                        </span>
                        <span v-if="!hostVerification?.invalid" class="text-xs text-gray-600">{{ t(status.managed_password.state === 'unbound' ? 'devices.passwordUnboundHint' : 'devices.passwordNotIssuedHint') }}</span>
                      </template>
                      <span
                        v-else-if="status.managed_password.state === 'pending'"
                        class="inline-flex rounded-full bg-slate-200 px-2 py-0.5 text-xs font-medium text-slate-700"
                      >
                        {{ t('policy.devices.managedPasswordPending') }}
                      </span>
                      <span
                        v-else-if="status.managed_password.state === 'expired'"
                        class="inline-flex rounded-full bg-amber-100 px-2 py-0.5 text-xs font-medium text-amber-800"
                      >
                        {{ t('policy.devices.managedPasswordExpired') }}
                      </span>
                      <span v-else class="text-gray-500">{{ t('policy.devices.managedPasswordInactive') }}</span>
                      <span v-if="status.managed_password.peer_id" class="text-xs text-gray-600">
                        {{ status.managed_password.peer_id }}
                      </span>
                      <span v-if="status.managed_password.expires_at" class="text-xs text-gray-500">
                        · {{ t('policy.devices.managedPasswordExpires', { time: time(status.managed_password.expires_at) }) }}
                      </span>
                    </dd>
                  </template>
                  <template v-if="status.enrollment.effective_report">
                    <dt class="text-gray-600">{{ t('policy.devices.lastReportField') }}</dt>
                    <dd>{{ t('policy.scopes.revision', { rev: status.enrollment.effective_report.revision }) }} · {{ time(status.enrollment.effective_report.at) }}</dd>
                  </template>
                  <template v-if="status.enrollment.unsupported.length">
                    <dt class="text-gray-600">{{ t('policy.devices.unsupportedPlatformField') }}</dt><dd class="break-words">{{ status.enrollment.unsupported.join(', ') }}</dd>
                  </template>
                  <template v-if="buildUnsupported.length">
                    <dt class="text-gray-600">{{ t('policy.devices.unsupportedBuildField') }}</dt><dd class="break-words">{{ buildUnsupported.join(', ') }}</dd>
                  </template>
                </template>
              </dl>
            </div>
            <section v-if="hostVerification" class="space-y-2 rounded-md bg-indigo-50 p-3 text-sm">
              <h3 class="font-semibold">{{ t('policy.devices.verifyHost') }}</h3>
              <p v-if="hostVerification.invalid" class="text-amber-800">{{ t('policy.devices.invalidBinding') }}</p>
              <p v-else-if="hostVerification.pending" role="status">
                {{ t('policy.devices.verificationPending', { id: hostVerification.pending.peer_id, time: time(hostVerification.pending.expires_at) }) }}
              </p>
              <template v-else-if="hostVerification.choices.length">
                <label class="grid gap-1">{{ t('policy.devices.registeredHost') }}
                  <select v-model="hostSelection" class="field" :disabled="busy || conflict">
                    <option value="" disabled>{{ t('policy.devices.selectId') }}</option>
                    <option v-for="choice in hostVerification.choices" :key="choice.selection" :value="choice.selection">
                      {{ choice.peer_id }}
                    </option>
                  </select>
                </label>
                <div v-if="selectedHost" class="space-y-1">
                  <p v-if="selectedHostCheck">{{ t('policy.devices.aboutFingerprint') }} <code class="text-xs">{{ selectedHostCheck }}</code></p>
                  <p>{{ t('policy.devices.hostKeyHash') }} <code class="select-all break-all text-xs">{{ selectedHost.peer_fingerprint }}</code></p>
                  <button type="button" class="secondary" :disabled="busy" @click="copyHostFingerprint">{{ t('common.copy') }}</button>
                </div>
                <button type="button" class="primary" :disabled="busy || conflict || !selectedHost" @click="verifyHost">
                  {{ t('policy.devices.requestVerification') }}
                </button>
              </template>
              <p v-else>{{ t('policy.devices.noVerificationChoice') }}</p>
              <p v-if="!hostVerification.invalid">{{ t('policy.devices.verificationHint') }}</p>
              <button type="button" class="secondary" :disabled="busy" @click="loadDevice">{{ t('policy.devices.loadStatus') }}</button>
            </section>
            <p v-else-if="hostVerification === null" class="text-sm font-medium text-green-800">{{ t('policy.devices.hostVerified') }}</p>
            <section v-if="registrations && registrations.peers.length > 1" class="space-y-1 rounded-md bg-amber-50 p-3 text-sm">
              <h3 class="font-semibold">{{ t('policy.devices.sharedGuid', { count: registrations.peers.length }) }}</h3>
              <ul>
                <li v-for="peer in registrations.peers" :key="peer.id" class="break-all">
                  {{ peer.id }} · {{ t(peer.enabled ? 'policy.devices.peerEnabled' : 'policy.devices.peerDisabled') }}
                  <span v-if="registrations.reason === 'duplicate' && peer.selectable === false"> · {{ t('policy.devices.unassignedPeer') }}</span>
                </li>
              </ul>
              <p v-if="registrations.reason === 'duplicate' && !registrations.same_team">{{ t('policy.devices.assignedOnly') }}</p>
              <p v-else>{{ t(registrations.same_team ? 'policy.devices.sameTeam' : 'policy.devices.mixedTeams') }}</p>
              <p v-if="registrations.reason !== 'duplicate'">{{ t('policy.devices.ineligiblePeers') }}</p>
            </section>
            <section v-if="recoveryRequests.length" class="space-y-2 rounded-md border border-amber-200 bg-amber-50 p-3 text-sm">
              <h3 class="font-semibold">{{ t('policy.devices.recovery.title') }}</h3>
              <div v-for="item in recoveryRequests" :key="item.request_id" class="space-y-2 rounded-md bg-white p-3">
                <p class="font-medium text-amber-900">{{ t('policy.devices.recovery.' + item.reason) }}</p>
                <div class="grid gap-2 break-all sm:grid-cols-2">
                  <div>
                    <h4 class="font-medium">{{ t('policy.devices.recovery.current') }}</h4>
                    <p>{{ peerLabel(item.current_peer_id || item.peer_id) }}</p>
                  </div>
                  <div>
                    <h4 class="font-medium">{{ t('policy.devices.recovery.candidate') }}</h4>
                    <p>{{ item.peer_id }} · {{ platforms[item.platform] ?? item.platform }}</p>
                    <p>{{ t('policy.devices.recovery.requestId') }} <code class="select-all break-all text-xs">{{ item.request_id }}</code></p>
                  </div>
                </div>
                <details>
                  <summary>{{ t('policy.devices.recovery.compare') }}</summary>
                  <div class="grid gap-2 break-all sm:grid-cols-2">
                    <div>
                      <p>{{ t('policy.devices.recovery.host') }} <code class="text-xs">{{ item.registered_fingerprint || '—' }}</code></p>
                      <p>{{ t('policy.devices.recovery.policy') }} <code class="text-xs">{{ status.enrollment?.fingerprint || '—' }}</code></p>
                    </div>
                    <div>
                      <p>{{ t('policy.devices.recovery.host') }} <code class="text-xs">{{ item.peer_fingerprint }}</code></p>
                      <p>{{ t('policy.devices.recovery.policy') }} <code class="text-xs">{{ item.fingerprint }}</code></p>
                    </div>
                  </div>
                </details>
                <p v-if="item.state === 'independent' || item.state === 'rejected'">{{ t('policy.devices.recovery.result.' + item.state) }}</p>
                <p v-else-if="item.state === 'pending' && item.expires_at * 1000 <= Date.now()">{{ t('policy.devices.recovery.expired') }}</p>
                <template v-else-if="item.state === 'pending' || item.state === 'conflict'">
                  <p v-if="item.state === 'conflict'">{{ t('policy.devices.recovery.persistent') }}</p>
                  <p v-else>{{ t('policy.devices.requestExpires', { time: time(item.expires_at) }) }}</p>
                  <p>{{ t(item.can_replace ? 'policy.devices.recovery.check' : 'policy.devices.recovery.blocked') }}</p>
                  <p>{{ t('policy.devices.recovery.result.independent') }}</p>
                  <div class="flex flex-wrap gap-2">
                    <button v-for="action in recoveryActions" :key="action" type="button"
                      :class="action === 'replace' ? 'danger' : 'secondary'"
                      :disabled="busy || conflict || !item.request_id || (action === 'replace' && !item.can_replace)" @click="resolveRecovery(item, action)">
                      {{ t('policy.devices.recovery.action.' + action) }}
                    </button>
                  </div>
                </template>
              </div>
            </section>
            <section v-if="bootstrapRequests.length" class="space-y-2 rounded-md border border-indigo-200 bg-indigo-50 p-3 text-sm">
              <h3 class="font-semibold">{{ t('policy.devices.enrollmentRequests') }}</h3>
              <div v-for="item in bootstrapRequests" :key="item.request_id" class="space-y-2 rounded-md bg-white p-3">
                <p>{{ platforms[item.platform] }} · {{ t('policy.devices.requestExpires', { time: time(item.expires_at) }) }}</p>
                <template v-if="!item.approved">
                  <p v-if="item.verified_peer_id" class="break-all font-medium">{{ t('policy.devices.verifiedId', { id: peerLabel(item.verified_peer_id) }) }}</p>
                  <p v-else class="text-amber-800">{{ t(legacyPeers.length ? 'policy.devices.unverifiedId' : 'policy.devices.noEligibleId') }}</p>
                  <p v-if="item.verified_peer_id && item.managed_password_requested === true" class="font-medium text-amber-800">
                    {{ t('policy.devices.managedPasswordDisclosure') }}
                  </p>
                  <label v-if="!item.verified_peer_id" class="grid gap-1">{{ t('policy.devices.confirmId') }}
                    <select v-model="confirmedIds[item.request_id]" class="field" :disabled="busy || conflict">
                      <option value="" disabled>{{ t('policy.devices.selectId') }}</option>
                      <option v-for="peer in legacyPeers" :key="peer.id" :value="peer.id">{{ peerLabel(peer.id) }}</option>
                    </select>
                  </label>
                  <details v-if="bootstrapRequests.length > 1">
                    <summary>{{ t('policy.devices.fingerprintField') }}</summary>
                    <code class="block break-all text-xs">{{ item.fingerprint }}</code>
                  </details>
                </template>
                <button v-if="item.approved" class="danger" type="button" :disabled="busy || conflict" @click="revoke">
                  {{ t('policy.devices.cancelApproval') }}
                </button>
                <button v-else-if="metadata.delivery && item.request_id" class="primary" type="button" :disabled="busy || conflict || !approvalId(item)" @click="approve(item)">
                  {{ t('policy.devices.approveEnrollment') }}
                </button>
              </div>
            </section>
            <form class="flex flex-wrap items-end gap-2" @submit.prevent="assignTemplate">
              <label class="grid flex-1 gap-1 text-sm font-medium">
                {{ t('policy.devices.assignedTemplate') }}
                <select v-model="assignedTemplate" class="field" :disabled="busy">
                  <option value="">{{ t('policy.devices.useDefaultTemplate', { name: defaultTemplateName }) }}</option>
                  <option v-for="item in templates" :key="item.id" :value="item.id">
                    {{ item.name }}{{ item.is_default ? t('policy.scopes.defaultSuffix') : '' }}
                  </option>
                </select>
              </label>
              <button class="secondary" type="submit" :disabled="busy || conflict">{{ t('policy.devices.saveTemplate') }}</button>
            </form>
            <form class="flex flex-wrap items-end gap-2" @submit.prevent="assign">
              <label class="grid flex-1 gap-1 text-sm font-medium">
                {{ t('policy.devices.assignedGroup') }}
                <select v-model="assignedGroup" class="field" :disabled="busy">
                  <option value="">{{ t('policy.devices.noGroup') }}</option>
                  <option v-for="group in groups" :key="group.id" :value="group.id">{{ group.name }}</option>
                </select>
              </label>
              <button class="secondary" type="submit" :disabled="busy || conflict">{{ t('policy.devices.saveAssignment') }}</button>
            </form>
            <div class="flex flex-wrap gap-2">
              <button v-if="status.enrollment?.disposition === 'active'" class="secondary" type="button"
                :disabled="busy || conflict" @click="requestDeviceRestart">
                {{ t('policy.devices.requestRestart') }}
              </button>
              <button v-if="status.ticket_pending || status.enrollment?.disposition === 'active'" class="danger" type="button"
                :disabled="busy || conflict" @click="revoke">
                {{ status.enrollment?.disposition === 'active' ? t('policy.devices.revokeEnrollment') : t('policy.devices.cancelTicket') }}
              </button>
            </div>
            <p v-if="!metadata.delivery" class="text-sm text-gray-600">
              {{ t('policy.devices.enrollmentUnavailable') }}
            </p>
            <form v-else-if="status.enrollment?.disposition !== 'active' && !approval" class="space-y-3 border-t border-gray-200 pt-3" @submit.prevent="issueTicket">
              <p class="text-sm text-gray-600">{{ t('policy.devices.enrollmentIntro') }} <code>--policy identity</code>.</p>
              <p class="text-sm text-gray-600">{{ t('policy.devices.policyAuthority') }} <span class="break-all font-medium">{{ metadata.delivery.authority }}</span></p>
              <div class="text-xs text-gray-600">{{ t('policy.devices.authorityFingerprint') }} <code class="break-all">{{ metadata.delivery.fingerprint }}</code></div>
              <label class="grid gap-1 text-sm font-medium">
                {{ t('policy.devices.devicePolicyKey') }}
                <input v-model.trim="policyKey" required maxlength="44" type="text" spellcheck="false" class="field" :disabled="busy" />
              </label>
              <label class="grid gap-1 text-sm font-medium">
                {{ t('policy.devices.deviceKeyFingerprint') }}
                <input v-model.trim="fingerprint" required maxlength="64" pattern="[a-f0-9]{64}"
                  type="text" spellcheck="false" class="field" :disabled="busy" />
              </label>
              <button class="primary" type="submit" :disabled="busy || conflict">{{ t('policy.devices.issueTicket') }}</button>
            </form>
          </template>

          <div v-if="ticket && selectedGuid === deviceInput" class="space-y-2 rounded-md border border-indigo-200 bg-indigo-50 p-3 text-sm">
            <label class="grid gap-1 font-medium">
              {{ t('policy.devices.oneUseTicket') }}
              <input :value="ticket.ticket" type="text" readonly spellcheck="false" class="field font-mono" @focus="selectTicket" />
            </label>
            <p>{{ t('policy.devices.ticketExpires', { time: time(ticket.expires_at) }) }}</p>
            <button class="secondary" type="button" @click="ticket = null">{{ t('policy.devices.hideTicket') }}</button>
          </div>
        </section>
      </div>

      <section v-else class="space-y-3" :aria-label="t('policy.audit.ariaLabel')">
        <button class="secondary" type="button" :disabled="busy" @click="refresh">{{ t('policy.audit.refresh') }}</button>
        <div class="overflow-x-auto rounded-lg border border-gray-200">
          <table class="w-full divide-y divide-gray-200 text-sm">
            <thead class="bg-gray-50 text-left text-gray-600">
              <tr>
                <th v-for="col in auditColumns" :key="col" class="px-4 py-2">{{ t(`policy.audit.cols.${col}`) }}</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-gray-100">
              <tr v-for="(event, index) in audit" :key="index">
                <td class="whitespace-nowrap px-4 py-2">{{ time(event.at) }}</td>
                <td class="px-4 py-2">{{ event.actor }}</td>
                <td class="px-4 py-2">{{ tMap('policy.audit.actions', event.action, event.action) }}</td>
                <td class="max-w-72 break-all px-4 py-2">{{ auditScope(event) }}</td>
                <td class="px-4 py-2">{{ event.revision }}</td>
                <td class="px-4 py-2">{{ tMap('policy.audit.outcomes', event.outcome, event.outcome) }}</td>
              </tr>
              <tr v-if="!audit.length"><td colspan="6" class="px-4 py-5 text-gray-600">{{ t('policy.audit.none') }}</td></tr>
            </tbody>
          </table>
        </div>
      </section>
    </template>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useProfileStore } from '@/stores/profileStore'
import { t, tMap } from '@/i18n'
import PolicyEditor from './PolicyEditor.vue'
import PasswordPolicy from './PasswordPolicy.vue'
import RememberedTokens from '../RememberedTokens.vue'
import {
  allowsValue, deviceLabel, devicePath, emptyRules, modes, platforms, PolicyRequestError, request, scopePath, showError, time,
  type AuditEvent, type BootstrapRequest, type CatalogReply, type Device, type DeviceStatus, type Group,
  type RecoveryRequest, type ScopeKind, type ScopeReply, type Template,
} from './policy'

const tabs = [
  { id: 'editor', labelKey: 'policy.tabs.editor' },
  { id: 'templates', labelKey: 'policy.tabs.templates' },
  { id: 'devices', labelKey: 'policy.tabs.devices' },
  { id: 'passwords', labelKey: 'policy.tabs.passwords' },
  { id: 'remembered', labelKey: 'policy.tabs.remembered' },
  { id: 'audit', labelKey: 'policy.tabs.audit' },
] as const
const auditColumns = ['time', 'actor', 'action', 'target', 'revision', 'outcome'] as const
type Tab = typeof tabs[number]['id']
type Ticket = { ticket: string; expires_at: number; authority: string }

const profileStore = useProfileStore()
const canManageTokens = computed(() => profileStore.loaded && profileStore.isSystemAdmin)
const visibleTabs = computed(() => tabs.filter(item => item.id !== 'remembered' || canManageTokens.value))
const tab = ref<Tab>('editor')
const metadata = ref<CatalogReply | null>(null)
const busy = ref(false)
const error = ref('')
const notice = ref('')
const conflict = ref(false)
const groupRevision = ref('')
const templateRevision = ref('')
const defaultTemplateId = ref<string | null>(null)
const templates = ref<Template[]>([])
const groups = ref<Group[]>([])
const devices = ref<Device[]>([])
const kind = ref<ScopeKind>('template')
const scopeId = ref('')
const scope = ref<ScopeReply | null>(null)
const rules = ref(emptyRules())
const requestRestartOnPublish = ref(false)
const hasDraft = computed(() => !!scope.value && rules.value !== scope.value.rules)
const restoreRevision = ref('')
const deviceSearch = ref('')
const pendingOnly = ref(false)
const pendingCount = computed(() => devices.value.filter(device => device.pending_approval).length)
function registrationLabel(device: Device): string {
  if (!profileStore.isSystemAdmin || !device.aliases?.length) return deviceLabel(device)
  return device.aliases.map(peer => peer.hostname ? `${peer.hostname} (${peer.id})` : peer.id).join(', ')
}
function enrollmentLabel(device: Device): string {
  if (!profileStore.isSystemAdmin || !device.pending_approval) return registrationLabel(device)
  const ids = device.pending_peer_ids
  if (!device.aliases?.length || !ids?.length) {
    return `${t(device.aliases?.length ? 'devices.pendingShared' : 'devices.pendingApproval')} · ${registrationLabel(device)}`
  }
  return device.aliases.filter(peer => !pendingOnly.value || device.pending_shared || ids.includes(peer.id)).map(peer => {
    const label = peer.hostname ? `${peer.hostname} (${peer.id})` : peer.id
    if (ids.includes(peer.id)) return `${t('devices.pendingApproval')} · ${label}`
    return device.pending_shared ? `${t('devices.pendingShared')} · ${label}` : label
  }).join(', ')
}
const matchingDevices = computed(() => {
  const query = deviceSearch.value.toLowerCase()
  return devices.value.filter(device => (!pendingOnly.value || device.pending_approval)
    && (!query || enrollmentLabel(device).toLowerCase().includes(query) || device.guid.toLowerCase().includes(query)))
})
const deviceInput = ref('')
const selectedGuid = ref('')
const status = ref<DeviceStatus | null>(null)
const assignedGroup = ref('')
const assignedTemplate = ref('')
const editingGroup = ref<Group>()
const groupName = ref('')
const editingTemplate = ref<Template>()
const templateName = ref('')
const templateDescription = ref('')
const cloneFromTemplateId = ref('')
const templateIsDefault = ref(false)
const policyKey = ref('')
const fingerprint = ref('')
const ticket = ref<Ticket | null>(null)
const audit = ref<AuditEvent[]>([])

const restartRequiredKeys = computed(() => {
  const entries = metadata.value?.catalog.entries ?? []
  return new Set(entries.filter(e => e.effect === 'next-app-start').map(e => e.key))
})
const restartRequiredCount = computed(() => {
  const keys = new Set([
    ...Object.keys(rules.value.defaults),
    ...Object.keys(rules.value.enforced),
  ])
  let count = 0
  for (const key of keys) {
    if (restartRequiredKeys.value.has(key)) count++
  }
  return count
})

const selectedTemplate = computed(() =>
  kind.value === 'template' ? templates.value.find(item => item.id === scopeId.value) ?? null : null,
)
const defaultTemplateName = computed(() =>
  templates.value.find(item => item.is_default)?.name ?? t('policy.devices.defaultName'),
)
const effectiveTemplateLabel = computed(() => {
  if (!status.value) return '—'
  const id = status.value.effective_template_id
  if (!id) return t('policy.devices.noneLabel')
  const item = templates.value.find(entry => entry.id === id)
  const name = item?.name ?? id
  return status.value.template_id ? name : t('policy.devices.usingDefaultSuffix', { name })
})

const approval = computed(() => status.value?.bootstrap_requests?.find(item => item.approved))
const bootstrapRequests = computed(() => {
  if (status.value?.ticket_pending || status.value?.enrollment?.disposition === 'active') return []
  if (approval.value) return [approval.value]
  return status.value?.bootstrap_requests?.filter(item => !item.verified_peer_id || profileStore.isSystemAdmin) ?? []
})
function peerLabel(id: string): string {
  const device = devices.value.find(item => item.guid === selectedGuid.value)
  const hostname = device?.aliases?.find(peer => peer.id === id)?.hostname ?? (device?.peer_id === id ? device.hostname : null)
  return hostname ? `${id} · ${hostname}` : id
}
const registrations = computed(() => profileStore.isSystemAdmin ? status.value?.registrations : undefined)
const legacyPeers = computed(() => registrations.value?.peers.filter(peer =>
  peer.enabled && peer.selectable === true && peer.host_check,
) ?? [])
const hostVerification = computed(() => profileStore.loaded && profileStore.isSystemAdmin &&
  status.value?.enrollment?.disposition === 'active' ? status.value.host_verification : undefined)
const hostSelection = ref('')
const selectedHost = computed(() => hostSelection.value && !hostVerification.value?.invalid && !hostVerification.value?.pending
  ? hostVerification.value?.choices.find(choice => choice.selection === hostSelection.value) : undefined)
const selectedHostCheck = computed(() => registrations.value?.peers.find(peer => peer.id === selectedHost.value?.peer_id)?.host_check)
const confirmedIds = ref<Record<string, string>>({})
watch([deviceInput, status], () => {
  hostSelection.value = ''
  confirmedIds.value = Object.fromEntries(bootstrapRequests.value.filter(item => !item.verified_peer_id).map(item => [item.request_id, '']))
})
function approvalId(item: BootstrapRequest): string | undefined {
  if (!profileStore.isSystemAdmin) return
  if (item.verified_peer_id) return item.verified_peer_id
  const id = confirmedIds.value[item.request_id]
  return legacyPeers.value.find(peer => peer.id === id)?.id
}
const statusLabel = computed(() => {
  if (status.value?.ticket_pending || approval.value) return t('policy.statuses.waitingEnrollment')
  const enrollment = status.value?.enrollment
  if (!enrollment) return t('policy.statuses.unenrolled')
  if (enrollment.disposition === 'revoked' && enrollment.status === 'pending') return t('policy.statuses.revocationPending')
  return tMap('policy.statuses', enrollment.status, enrollment.status)
})
const buildUnsupported = computed(() => {
  const enrollment = status.value?.enrollment
  const report = enrollment?.effective_report
  if (!report || report.revision !== enrollment?.target_revision) return []
  return Object.keys(report.sources).filter(key => report.sources[key] === 'unsupported')
})

async function run(work: () => Promise<void>): Promise<void> {
  if (busy.value) return
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    await work()
  } catch (reason) {
    error.value = showError(reason)
    if (reason instanceof PolicyRequestError && reason.conflict) conflict.value = true
  } finally {
    busy.value = false
  }
}

async function readTargets(): Promise<void> {
  const [templateReply, groupReply, deviceReply] = await Promise.all([
    request<{ revision: string; default_template_id: string | null; templates: Template[] }>('get', '/templates'),
    request<{ revision: string; groups: Group[] }>('get', '/groups'),
    request<{ devices: Device[] }>('get', '/devices'),
  ])
  templates.value = templateReply.templates
  templateRevision.value = templateReply.revision
  defaultTemplateId.value = templateReply.default_template_id
  groups.value = groupReply.groups
  groupRevision.value = groupReply.revision
  devices.value = deviceReply.devices
}

async function readEditor(): Promise<void> {
  const selected = scopeId.value
  scope.value = null
  restoreRevision.value = ''
  requestRestartOnPublish.value = false
  if (!selected) return
  const next = await request<ScopeReply>('get', scopePath({ kind: kind.value, id: selected }))
  scope.value = next
  rules.value = next.rules
}

async function readDevice(): Promise<void> {
  status.value = selectedGuid.value
    ? await request<DeviceStatus>('get', `${devicePath(selectedGuid.value)}/status`)
    : null
  assignedGroup.value = status.value?.group_id ?? ''
  assignedTemplate.value = status.value?.template_id ?? ''
}

async function refresh(): Promise<void> {
  await run(async () => {
    if (!metadata.value) metadata.value = await request<CatalogReply>('get', '/catalog')
    await readTargets()
    if (tab.value === 'editor') {
      if (kind.value === 'template' && !templates.value.some(item => item.id === scopeId.value)) {
        scopeId.value = defaultTemplateId.value ?? templates.value[0]?.id ?? ''
      }
      if (kind.value === 'group' && !groups.value.some(group => group.id === scopeId.value)) scopeId.value = ''
      await readEditor()
    } else if (tab.value === 'devices') {
      await readDevice()
    } else if (tab.value === 'audit') {
      audit.value = (await request<{ events: AuditEvent[] }>('get', '/audit')).events
    }
    conflict.value = false
  })
}
onMounted(refresh)

function openTab(next: Tab): void {
  if (tab.value === next) return
  tab.value = next
  ticket.value = null
  if (next === 'passwords' || next === 'remembered') {
    error.value = ''
    notice.value = ''
    return
  }
  void refresh()
}

function selectScope(): void {
  if (kind.value === 'global') scopeId.value = 'all'
  else if (kind.value === 'template') scopeId.value = defaultTemplateId.value ?? templates.value[0]?.id ?? ''
  else scopeId.value = ''
  void loadEditor()
}

async function loadEditor(): Promise<void> {
  await run(async () => {
    await readEditor()
    conflict.value = false
  })
}

async function updateScope(change: object, message: string): Promise<void> {
  const selected = scope.value
  if (!selected) return
  await run(async () => {
    await request('put', scopePath(selected.scope), { base_revision: selected.revision, ...change })
    await readEditor()
    notice.value = message
  })
}

function publish(): Promise<void> {
  const restart = requestRestartOnPublish.value
  return updateScope(
    restart ? { rules: rules.value, request_restart: true } : { rules: rules.value },
    restart ? t('policy.publishBar.publishedWithRestart') : t('policy.publishBar.published'),
  )
}

function clearPolicy(): void {
  if (window.confirm(t('policy.publishBar.confirmClear'))) {
    void updateScope({ rules: emptyRules() }, t('policy.publishBar.cleared'))
  }
}

function restore(): void {
  const revision = restoreRevision.value
  if (window.confirm(t('policy.publishBar.confirmRestore', { rev: revision }))) {
    void updateScope({ rollback_revision: revision }, t('policy.publishBar.restored'))
  }
}

function exportRules(): void {
  const url = URL.createObjectURL(new Blob([JSON.stringify(rules.value, null, 2)], { type: 'application/json' }))
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = 'managed-settings.json'
  anchor.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

async function importRules(event: Event): Promise<void> {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file || !metadata.value) return
  const catalog = metadata.value.catalog.entries
  error.value = ''
  notice.value = ''
  try {
    if (file.size > 65536) throw new Error(t('policy.importErrors.tooLarge'))
    const raw: unknown = JSON.parse(await file.text())
    if (!plainObject(raw) || Object.keys(raw).length !== 2) throw new Error(t('policy.importErrors.invalidShape'))
    const next = emptyRules()
    for (const mode of modes) {
      const values = raw[mode]
      if (!plainObject(values)) throw new Error(t('policy.importErrors.invalidShape'))
      for (const [key, value] of Object.entries(values)) {
        const entry = catalog.find(item => item.key === key)
        if (!entry?.modes.includes(mode === 'defaults' ? 'default' : mode) || !allowsValue(entry, value)) {
          throw new Error(t('policy.importErrors.invalidEntry', { key }))
        }
        next[mode][key] = value
      }
    }
    rules.value = next
    notice.value = t('policy.importErrors.loaded')
  } catch (reason) {
    error.value = reason instanceof SyntaxError ? t('policy.importErrors.invalidJson') : (reason as Error).message
  }
}

function plainObject(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value)
}

function editTemplate(item?: Template): void {
  editingTemplate.value = item
  templateName.value = item?.name ?? ''
  templateDescription.value = item?.description ?? ''
  cloneFromTemplateId.value = ''
  templateIsDefault.value = item?.is_default ?? false
}

function openTemplateEditor(item: Template): void {
  kind.value = 'template'
  scopeId.value = item.id
  tab.value = 'editor'
  void refresh()
}

async function saveTemplate(): Promise<void> {
  await run(async () => {
    const item = editingTemplate.value
    const payload: Record<string, unknown> = {
      base_revision: templateRevision.value,
      name: templateName.value,
      description: templateDescription.value,
    }
    if (!item && cloneFromTemplateId.value) {
      payload.clone_from_id = cloneFromTemplateId.value
    }
    if (templateIsDefault.value && !item?.is_default) {
      payload.is_default = true
    }
    await request(item ? 'put' : 'post', item ? `/templates/${item.id}` : '/templates', payload)
    editTemplate()
    await readTargets()
    await readDevice()
    notice.value = item ? t('policy.templates.updated') : t('policy.templates.created')
  })
}

async function makeDefaultTemplate(item: Template): Promise<void> {
  await run(async () => {
    await request('put', `/templates/${item.id}/default`, { base_revision: templateRevision.value })
    await readTargets()
    await readDevice()
    notice.value = t('policy.templates.nowDefault', { name: item.name })
  })
}

function deleteTemplate(item: Template): void {
  if (!window.confirm(t('policy.templates.confirmDelete', { name: item.name }))) return
  void run(async () => {
    await request('delete', `/templates/${item.id}`, { base_revision: templateRevision.value })
    if (editingTemplate.value?.id === item.id) editTemplate()
    if (kind.value === 'template' && scopeId.value === item.id) {
      scopeId.value = defaultTemplateId.value ?? ''
    }
    await readTargets()
    await readDevice()
    notice.value = t('policy.templates.deleted')
  })
}

async function assignTemplate(): Promise<void> {
  if (!status.value) return
  await run(async () => {
    await request('put', `${devicePath(selectedGuid.value)}/template`, {
      base_revision: status.value!.revision, template_id: assignedTemplate.value || null,
    })
    await readTargets()
    await readDevice()
    notice.value = t('policy.devices.templateSaved')
  })
}

function editGroup(group?: Group): void {
  editingGroup.value = group
  groupName.value = group?.name ?? ''
}

async function saveGroup(): Promise<void> {
  await run(async () => {
    const group = editingGroup.value
    await request(group ? 'put' : 'post', group ? `/groups/${group.id}` : '/groups', {
      base_revision: groupRevision.value, name: groupName.value,
    })
    editGroup()
    await readTargets()
    await readDevice()
    notice.value = group ? t('policy.devices.groupSaved') : t('policy.devices.groupCreated')
  })
}

function deleteGroup(group: Group): void {
  if (!window.confirm(t('policy.devices.confirmDeleteGroup', { name: group.name }))) return
  void run(async () => {
    await request('delete', `/groups/${group.id}`, { base_revision: groupRevision.value })
    if (editingGroup.value?.id === group.id) editGroup()
    await readTargets()
    await readDevice()
    notice.value = t('policy.devices.groupDeleted')
  })
}

async function loadDevice(): Promise<void> {
  await run(async () => {
    if (selectedGuid.value !== deviceInput.value) {
      ticket.value = null
      policyKey.value = ''
      fingerprint.value = ''
    }
    selectedGuid.value = deviceInput.value
    status.value = null
    await readDevice()
  })
}

async function assign(): Promise<void> {
  if (!status.value) return
  await run(async () => {
    await request('put', `${devicePath(selectedGuid.value)}/group`, {
      base_revision: status.value!.revision, group_id: assignedGroup.value || null,
    })
    await readTargets()
    await readDevice()
    notice.value = t('policy.devices.assignmentSaved')
  })
}

async function copyHostFingerprint(): Promise<void> {
  if (!selectedHost.value) return
  try {
    await navigator.clipboard.writeText(selectedHost.value.peer_fingerprint)
    notice.value = t('common.copied')
  } catch {
    error.value = t('policy.devices.copyFingerprintFailed')
  }
}

async function verifyHost(): Promise<void> {
  const host = selectedHost.value
  const current = status.value
  if (!host || !current || conflict.value || selectedGuid.value !== deviceInput.value) return
  const about = selectedHostCheck.value ? `${t('policy.devices.aboutFingerprint')} ${selectedHostCheck.value}\n` : ''
  if (!window.confirm(t('policy.devices.confirmVerification', { id: host.peer_id, about, fingerprint: host.peer_fingerprint }))) return
  await run(async () => {
    await request('post', `${devicePath(selectedGuid.value)}/verify-host`, {
      base_revision: current.revision, peer_id: host.peer_id, selection: host.selection,
    })
    status.value = null
    await readDevice()
  })
}

async function requestDeviceRestart(): Promise<void> {
  if (!status.value || !window.confirm(t('policy.devices.confirmRestart'))) return
  await run(async () => {
    await request('post', `${devicePath(selectedGuid.value)}/restart`, {
      base_revision: status.value!.revision,
    })
    await readTargets()
    await readDevice()
    notice.value = t('policy.devices.restartRequested')
  })
}

const recoveryRequests = computed(() => profileStore.isSystemAdmin ? status.value?.recovery_requests ?? [] : [])
const recoveryActions = ['independent', 'reject', 'replace'] as const

function fingerprintExcerpt(value: string): string {
  return `${value.slice(0, 8)}…${value.slice(-8)}`
}

async function resolveRecovery(item: RecoveryRequest, action: typeof recoveryActions[number]): Promise<void> {
  const current = status.value
  const guid = selectedGuid.value
  if (!current || busy.value || conflict.value || guid !== deviceInput.value || !item.request_id
    || (action === 'replace' && !item.can_replace)
    || !recoveryRequests.value.includes(item) || !['pending', 'conflict'].includes(item.state)) return
  if (item.state === 'pending' && item.expires_at * 1000 <= Date.now()) {
    error.value = t('policy.devices.recovery.expired')
    return
  }
  if (!window.confirm(t('policy.devices.recovery.confirm.' + action, {
    id: item.peer_id, host: fingerprintExcerpt(item.peer_fingerprint), policy: fingerprintExcerpt(item.fingerprint),
  }))) return
  await run(async () => {
    await request('post', `${devicePath(guid)}/recovery`, {
      base_revision: current.revision, request_id: item.request_id, action,
    })
    status.value = null
    ticket.value = null
    await readTargets()
    await readDevice()
    notice.value = t('policy.devices.recovery.result.' + (action === 'reject' ? 'rejected' : action))
  })
}

async function approve(item: BootstrapRequest): Promise<void> {
  const id = approvalId(item)
  if (!item.request_id || !status.value || !id || conflict.value || selectedGuid.value !== deviceInput.value) return
  const platform = platforms[item.platform]
  const managedPassword = !!item.verified_peer_id && item.managed_password_requested === true
  if (managedPassword) {
    const confirmation = t('policy.devices.confirmVerifiedApproval', { platform, id })
    if (!window.confirm(`${confirmation}\n\n${t('policy.devices.managedPasswordDisclosure')}`)) return
  } else if (!item.verified_peer_id) {
    if (!window.confirm(t('policy.devices.confirmLegacyApproval', {
      platform, id, host: legacyPeers.value.find(peer => peer.id === id)?.host_check,
      policy: fingerprintExcerpt(item.fingerprint),
    }))) return
  }
  await run(async () => {
    await request('post', `${devicePath(selectedGuid.value)}/bootstrap`, {
      base_revision: status.value!.revision, request_id: item.request_id,
      platform: item.platform, peer_id: id,
      ...(managedPassword && { managed_password: true }),
      ...(!item.verified_peer_id && { confirm_legacy: true }),
    })
    ticket.value = null
    status.value = null
    await readDevice()
    await readTargets()
    notice.value = t('policy.devices.approved')
  })
}

async function issueTicket(): Promise<void> {
  if (!status.value) return
  if (bootstrapRequests.value.length && !window.confirm(t('policy.devices.confirmReplaceRequests'))) return
  await run(async () => {
    ticket.value = await request<Ticket>('post', `${devicePath(selectedGuid.value)}/enrollment`, {
      base_revision: status.value!.revision, public_key: policyKey.value, fingerprint: fingerprint.value,
    })
    policyKey.value = ''
    fingerprint.value = ''
    await readTargets()
    await readDevice()
  })
}

function selectTicket(event: FocusEvent): void {
  (event.target as HTMLInputElement).select()
}

function revoke(): void {
  if (!status.value || !window.confirm(status.value.enrollment?.disposition === 'active'
    ? t('policy.devices.confirmRevoke')
    : approval.value ? t('policy.devices.confirmCancelApproval') : t('policy.devices.confirmCancelTicket'))) return
  void run(async () => {
    await request('delete', `${devicePath(selectedGuid.value)}/enrollment`, { base_revision: status.value!.revision })
    ticket.value = null
    await readTargets()
    await readDevice()
    notice.value = t('policy.devices.enrollmentUpdated')
  })
}

function auditScope(event: AuditEvent): string {
  if (event.target_kind === 'global') return t('policy.scopes.global')
  if (event.target_kind === 'template') return templates.value.find(item => item.id === event.target_id)?.name ?? event.target_id
  if (event.target_kind === 'group') return groups.value.find(group => group.id === event.target_id)?.name ?? event.target_id
  const device = devices.value.find(item => item.guid === event.target_id)
  return device ? registrationLabel(device) : event.target_id
}
</script>

<style scoped>
/* Keep focused settings above the action bar when its buttons wrap. */
.policy-editor :deep(:is(input, select, button, summary)) {
  scroll-margin-block-end: 10rem;
}
@media (min-width: 640px) {
  .policy-editor :deep(:is(input, select, button, summary)) {
    scroll-margin-block-end: 5rem;
  }
}
.field {
  border-color: #d1d5db;
  border-radius: 0.375rem;
  font-size: 0.875rem;
}
.primary, .secondary, .danger {
  display: inline-block;
  border: 1px solid transparent;
  border-radius: 0.375rem;
  padding: 0.45rem 0.75rem;
  font-size: 0.875rem;
  font-weight: 500;
}
.primary {
  background: var(--brand);
  color: var(--brand-on);
}
.primary:hover:not(:disabled) {
  background: var(--brand-hover); color: var(--brand-on-hover);
}
.secondary {
  border-color: #d1d5db;
  background: white;
  color: #374151;
}
.secondary:hover:not(:disabled) {
  background: #f9fafb;
}
.danger {
  color: #991b1b;
  border-color: #fecaca;
  background: white;
}
.danger:hover:not(:disabled) {
  background: #fef2f2;
}
button:disabled {
  opacity: 0.5;
}
</style>
