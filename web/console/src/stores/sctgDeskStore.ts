/*!
=========================================================
* © 2024 Ronan LE MEILLAT for SCTG Development
=========================================================
This website use:
- Vite, Vue3, FontAwesome 6, TailwindCss 3
- And many others
*/
import { UserInfo, Configuration } from "@/api";
import { basePath } from "@/utilities/api";
import { defineStore } from "pinia";

const SESSION_STORAGE_KEY = 'sctgdesk.session';

interface StoredSession {
  accessToken: string;
  user: UserInfo;
  id?: string | null;
  uuid_base64?: string | null;
}

export const useUserStore = defineStore('user', {
  state: () => {
    return {
      user: null as UserInfo | null,
      api_configuration: null as Configuration | null,
      id: null as string | null,
      uuid_base64: null as string | null,
      oidc_code: null as string | null,
      oidc_provider: null as string | null,
    }
  },
  actions: {
    persistSession(): void {
      const token = typeof this.api_configuration?.accessToken === 'string'
        ? this.api_configuration.accessToken
        : '';
      if (!token || !this.user) {
        return;
      }
      const payload: StoredSession = {
        accessToken: token,
        user: this.user,
        id: this.id,
        uuid_base64: this.uuid_base64,
      };
      try {
        localStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify(payload));
      } catch {
        // Ignore storage quota or private-mode restrictions.
      }
    },
    restoreSession(): boolean {
      if (this.user && this.api_configuration?.accessToken) {
        return true;
      }
      try {
        const raw = localStorage.getItem(SESSION_STORAGE_KEY);
        if (!raw) return false;
        const parsed = JSON.parse(raw) as Partial<StoredSession> | null;
        if (!parsed?.accessToken || !parsed?.user?.name) {
          localStorage.removeItem(SESSION_STORAGE_KEY);
          return false;
        }
        const config = new Configuration({ basePath });
        config.accessToken = parsed.accessToken as any;
        this.user = parsed.user;
        this.api_configuration = config;
        this.id = parsed.id ?? null;
        this.uuid_base64 = parsed.uuid_base64 ?? null;
        return true;
      } catch {
        try {
          localStorage.removeItem(SESSION_STORAGE_KEY);
        } catch {
          // Ignore storage error.
        }
        return false;
      }
    },
    clearSession(): void {
      try {
        localStorage.removeItem(SESSION_STORAGE_KEY);
        localStorage.removeItem('web-account-credential');
        localStorage.removeItem('option:local:access_token');
        localStorage.removeItem('option:local:user_info');
        sessionStorage.removeItem('sctgdesk.currentPage');
      } catch {
        // Ignore storage error.
      }
      this.$reset();
    },
  },
})
