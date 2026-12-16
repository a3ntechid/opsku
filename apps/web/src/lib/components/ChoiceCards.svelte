<script lang="ts">
	export interface ChoiceOption<T extends string = string> {
		value: T;
		label: string;
		description?: string;
	}

	let {
		label,
		options,
		value = $bindable(),
		columns = 'sm:grid-cols-3'
	}: {
		label: string;
		options: ChoiceOption[];
		value: string;
		columns?: string;
	} = $props();
</script>

<div role="radiogroup" aria-label={label} class="grid grid-cols-1 gap-2 {columns}">
	{#each options as option (option.value)}
		{@const active = value === option.value}
		<button
			type="button"
			role="radio"
			aria-checked={active}
			onclick={() => (value = option.value)}
			class="min-h-[44px] rounded-2xl border px-3.5 py-2.5 text-left transition {active
				? 'border-primary bg-elevated ring-2 ring-primary'
				: 'border-[var(--control-border)] bg-card hover:bg-elevated'}"
		>
			<div class="text-sm font-semibold text-foreground">{option.label}</div>
			{#if option.description}
				<div class="mt-0.5 text-xs text-muted-foreground">{option.description}</div>
			{/if}
		</button>
	{/each}
</div>
