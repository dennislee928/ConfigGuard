# Rules

| Rule | Title | Default severity |
|---|---|---|
| [CG-CRED-001](CG-CRED-001.md) | Hardcoded credential | high |
| [CG-CRED-002](CG-CRED-002.md) | Weak credential | high |
| [CG-CRED-003](CG-CRED-003.md) | Default credential | high |
| [CG-CRED-004](CG-CRED-004.md) | Unsafe credential fallback | high |
| [CG-CRED-005](CG-CRED-005.md) | Credential reused across variables | medium |
| [CG-CRED-006](CG-CRED-006.md) | Credential embedded in connection string | high |
| [CG-CRED-007](CG-CRED-007.md) | Secret defined but not used | low |
| [CG-CRED-010](CG-CRED-010.md) | Provider token or private key exposed | critical |
| [CG-AUTH-001](CG-AUTH-001.md) | Empty credential | high |
| [CG-AUTH-002](CG-AUTH-002.md) | Authentication disabled or anonymous access allowed | high |
| [CG-EXPO-001](CG-EXPO-001.md) | Secret passed through build ARG/ENV | high |
| [CG-EXPO-002](CG-EXPO-002.md) | Secret passed as a command-line argument | high |
| [CG-CI-001](CG-CI-001.md) | Hardcoded secret in CI configuration | high |
| [CG-IMG-001](CG-IMG-001.md) | Image default credential in effect | high |
| [CG-IMG-002](CG-IMG-002.md) | Secret not consumed by the service image | medium |
