import tseslint from 'typescript-eslint';

export default tseslint.config(
  { ignores: ['node_modules/**', '.worktrees/**', '.contract/**', 'dist/**', 'coverage/**'] },
  ...tseslint.configs.recommended,
);
