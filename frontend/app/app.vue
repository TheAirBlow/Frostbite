<template>
  <NuxtLoadingIndicator color="var(--color-primary)" />
  <NuxtLayout>
    <NuxtPage />
  </NuxtLayout>
</template>

<script setup lang="ts">
const { locale, rtl, tag } = useT()

watchEffect(() => setFormatLocale(tag.value))
useHead({
  htmlAttrs: { lang: locale, dir: computed(() => (rtl.value ? 'rtl' : 'ltr')) },
  titleTemplate: title => (title && title !== 'Frostbite' ? `${title} · Frostbite` : 'Frostbite'),
})
// set here rather than in nuxt.config, so it follows the base URL's path
useHead({ link: [{ rel: 'icon', type: 'image/svg+xml', href: withBase('/favicon.svg') }] })
</script>
