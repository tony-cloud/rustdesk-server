import type { Messages } from '@/i18n'
import core from './core'
import admin from './admin'
import policy from './policy'

/** All the namespaces of this locale, merged: `core` (shell, login, devices, ...), `admin` (users, groups, ...), and `policy` (managed settings). */
const messages: Messages = { ...core, ...admin, ...policy }
export default messages
