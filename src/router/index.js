import { createRouter, createWebHashHistory } from 'vue-router'

import MainView from '../views/MainView.vue'

const routes = [
  {
    path: '/',
    name: 'main',
    component: MainView,
    meta: { title: 'ManualBox' }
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
