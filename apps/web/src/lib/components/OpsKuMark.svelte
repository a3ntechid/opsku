<script lang="ts">
	let { size = 20 }: { size?: number } = $props();
</script>

<svg
	width={size}
	height={size}
	viewBox="0 0 24 24"
	fill="none"
	stroke="currentColor"
	stroke-width="2"
	aria-hidden="true"
>
	<rect x="3" y="4" width="18" height="6" rx="2" />
	<rect x="3" y="14" width="18" height="6" rx="2" />
	<circle cx="7" cy="7" r="1" />
	<circle cx="7" cy="17" r="1" />
</svg>
