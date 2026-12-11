export const useThemeStore = defineStore('theme', () => {
  const primary = ref('')

  function applyToDom() {
    if (!import.meta.client) return
    const root = document.documentElement
    if (primary.value) {
      root.style.setProperty('--color-primary', primary.value)
      root.style.setProperty('--color-primary-content', contrastOf(primary.value))
    }
    else {
      root.style.removeProperty('--color-primary')
      root.style.removeProperty('--color-primary-content')
    }
  }

  function setPrimary(color: string) {
    primary.value = color
    applyToDom()
  }

  return { primary, setPrimary, applyToDom }
}, {
  persist: { storage: piniaPluginPersistedstate.localStorage(), pick: ['primary'] },
})
