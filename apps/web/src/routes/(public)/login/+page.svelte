<script lang="ts">
  import { goto } from '$app/navigation';
  import { resolve } from '$app/paths';
  import LoginForm from '#lib/LoginForm.svelte';
</script>

<LoginForm ondone={() => goto(resolve('/(app)'), { replace: true })} />
<div>
  <a class="step" href={resolve('/(public)/reset')}>Nie pamiętam hasła</a><br />
  <a class="step" href={resolve('/(public)/register')}>Mam kod założyciela</a>
</div>
