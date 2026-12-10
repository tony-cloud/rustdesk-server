/*!
=========================================================
* © 2024 Ronan LE MEILLAT for SCTG Development
=========================================================
This website use:
- Vite, Vue3, FontAwesome 6, TailwindCss 3
- And many others
*/
import { createApp } from 'vue'
import App from '@/App.vue'
import { createWebHistory, createRouter, RouteRecordRaw, NavigationGuardNext } from "vue-router"
import { createPinia } from 'pinia'
import { addJsonLD } from "./config/StructuredLDJson"
import { useUserStore } from '@/stores/sctgDeskStore';
import { useProfileStore } from '@/stores/profileStore';
import '@/index.css'
import { RouteLocationNormalized } from 'vue-router'
import { useVersionsStore } from '@/stores/versionsStore';

/**
 * The routes of the application.
 */
const routes = [
    {
        path: "/ui/index",
        component: () => import("@/views/IndexPage.vue"),
        name: 'index',
    },
    {
        path: "/ui/login",
        component: () => import("@/views/LoginPage.vue"),
        name: 'login',
    },
    {
        path: "/:pathMatch(.*)*",
        name: 'default',
        redirect: "/ui/login"
    },
] as RouteRecordRaw[]


const router = createRouter({
    /**
     * Determines the scroll behavior for a given route.
     *
     * @param {RouteLocationNormalized} to - The route object containing information about the destination route.
     * @return {{ el: string } | undefined}- A promise that resolves to an object with the element to scroll to, or undefined if no hash is present in the route.
     */
    scrollBehavior(to: RouteLocationNormalized): { el: string } | undefined {
        if (to.hash) {
            return {
                el: to.hash,
            }
        }
    },
    history: createWebHistory(),
    routes,
});

/**
 * The Pinia store for the application.
 */
const pinia = createPinia()

/**
 * The navigation guard for the application.
 * Restores any persisted browser session from localStorage and verifies it against the server.
 */
router.beforeEach(async (to: RouteLocationNormalized, _from: RouteLocationNormalized, next: NavigationGuardNext) => {
    const store = useUserStore(pinia);
    const profileStore = useProfileStore(pinia);
    if (!store.user || !store.api_configuration?.accessToken) {
        store.restoreSession();
    }
    const hasSession = Boolean(store.user && store.api_configuration?.accessToken);
    if (hasSession && !profileStore.loaded) {
        const valid = await profileStore.load();
        if (!valid) {
            store.clearSession();
            profileStore.reset();
            if (to.name !== 'login') {
                next({ name: 'login' });
                return;
            }
            next();
            return;
        }
    }
    const stillSignedIn = Boolean(store.user && store.api_configuration?.accessToken);
    if (to.name !== 'login' && !stillSignedIn) {
        next({ name: 'login' });
    } else if (to.name === 'login' && stillSignedIn && !to.query.oidc_code) {
        next({ name: 'index' });
    } else {
        next();
    }
});

/**
 * The application instance.
 */
createApp(App).use(pinia)
    .use(router)
    .mount('#app')
addJsonLD();

/**
 * Fetches the versions into the main pinia store.
 */
useVersionsStore(pinia).fetchVersions();