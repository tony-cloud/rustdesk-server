export default {
  remembered: {
    client: {
      title: '客户端令牌', type: '客户端令牌', batch: '按客户端 ID 撤销',
      impact: '撤销客户端令牌不会影响账户令牌或登录状态。此设备仍可使用密码重新连接。',
      confirm: '要撤销选中的客户端令牌吗？', revoke: '撤销客户端令牌',
    },
    account: {
      title: '账户令牌', type: '账户令牌', batch: '按用户 GUID 撤销',
      impact: '撤销账户令牌不会影响客户端令牌或登录状态。此用户仍可使用密码重新连接。',
      confirm: '要撤销选中的账户令牌吗？', revoke: '撤销账户令牌',
    },
    clientId: '客户端 ID', userGuid: '用户 GUID', host: '主机', allHosts: '所有主机',
    preview: '预览撤销范围', filter: '按 ID 或 GUID 筛选', managementId: '管理 ID',
    identity: '客户端和用户', scope: '密码来源和权限范围', activity: '使用情况', status: '状态',
    source: { managed: '托管密码', personal: '个人密码' },
    mode: {
      desktop: '远程桌面', files: '文件传输', terminal: '终端', tunnel: '隧道', camera: '摄像头', kvm: 'KVM',
    },
    created: '创建时间', used: '上次使用', expires: '过期时间', sync: '上次同步', stale: '主机上报信息已过时',
    state: { active: '有效', pending: '待生效', expired: '已过期', revoked: '已撤销' },
    single: '查看撤销范围', empty: '没有匹配的令牌。',
    aliases: '别名', registrations: '匹配的客户端注册记录',
    summary: '共影响 {count} 个令牌，涉及 {hosts} 台主机。',
    revoked: '已撤销 {count} 个令牌。',
    conflict: '撤销对象已变更。请刷新列表并重新预览撤销范围。',
    denied: '请以系统管理员身份登录后管理记住的连接。',
    invalid: '未找到目标。请检查 ID 或 GUID 并刷新列表。',
  },
}
