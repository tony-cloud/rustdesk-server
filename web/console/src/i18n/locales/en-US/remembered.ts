export default {
  remembered: {
    client: {
      title: 'Client tokens', type: 'Client token', batch: 'Revoke by client ID',
      impact: 'Revoking client tokens leaves account tokens and sign-ins unchanged. The device can connect again with a password.',
      confirm: 'Revoke the selected client tokens?', revoke: 'Revoke client tokens',
    },
    account: {
      title: 'Account tokens', type: 'Account token', batch: 'Revoke by user GUID',
      impact: 'Revoking account tokens leaves client tokens and sign-ins unchanged. The user can connect again with a password.',
      confirm: 'Revoke the selected account tokens?', revoke: 'Revoke account tokens',
    },
    clientId: 'Client ID', userGuid: 'User GUID', host: 'Host', allHosts: 'All hosts',
    preview: 'Preview revocation', filter: 'Filter by ID or GUID', managementId: 'Management ID',
    identity: 'Client and user', scope: 'Password source and scope', activity: 'Activity', status: 'Status',
    source: { managed: 'Managed password', personal: 'Personal password' },
    mode: {
      desktop: 'Desktop', files: 'File transfer', terminal: 'Terminal', tunnel: 'Tunnel', camera: 'Camera', kvm: 'KVM',
    },
    created: 'Created', used: 'Last used', expires: 'Expires', sync: 'Last sync', stale: 'Outdated host report',
    state: { active: 'Active', pending: 'Pending', expired: 'Expired', revoked: 'Revoked' },
    single: 'Review revocation', empty: 'No matching tokens.',
    aliases: 'Aliases', registrations: 'Matching client registrations',
    summary: 'Affected tokens · {count}   Affected hosts · {hosts}',
    revoked: 'Tokens revoked · {count}',
    conflict: 'The targets changed. Refresh the list and preview the revocation again.',
    denied: 'Sign in as a system administrator to manage remembered connections.',
    invalid: 'The target could not be found. Check the ID or GUID and refresh the list.',
  },
}
