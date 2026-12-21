import { createRouter, createWebHashHistory } from 'vue-router'

import MainView from '../views/MainView.vue'
import AccessPromptView from '../views/AccessPromptView.vue'

const routes = [
  {
    path: '/',
    name: 'main',
    component: MainView,
    meta: { title: 'ManualBox' }
  },
  {
    path: '/prompt',
    name: 'prompt',
    component: AccessPromptView,
    meta: { title: 'Allow file access?' }
  }
]

const router = createRouter({
  history: createWebHashHistory(),
  routes
})

router.afterEach((to) => {
  document.title = to.meta?.title || 'ManualBox'
})

export default router
