# 🛡️ Security & Abuse Lab — Evalon / V!BE GameTech

Projeto **defensivo** em Python (só biblioteca padrão, sem `pip install`).
Foco: autenticação, permissões, trilha de auditoria e detecção simples de abuso.

## Como rodar (VS Code)
1. `File > Open Folder...` e abra a pasta `security_abuse_lab`
2. Terminal (`Ctrl + '`):
   ```
   python main.py demo        # cenário completo
   python main.py verify      # confere integridade do log
   python -m unittest discover -s tests -v   # 11 testes
   ```
   (No Windows, se `python` não funcionar, use `py`.)
3. Ou aperte **F5** e escolha "Demo do Lab".

## Estrutura
| Arquivo | O que faz |
|---|---|
| `lab/auth.py` | PBKDF2-SHA256 + salt, política de senha, lockout (5 erros = 5 min), sessões com expiração |
| `lab/permissions.py` | RBAC: `user`, `moderator`, `admin` — negado por padrão |
| `lab/audit.py` | Log JSONL com **hash encadeado**: editar uma linha quebra a cadeia |
| `lab/abuse.py` | Regras de janela deslizante: brute force, password spraying, flood, review duplicada, rating bombing |
| `lab/service.py` | Junta tudo (`Lab`): registrar, logar, postar/apagar review, banir, mudar papel, ler auditoria |
| `main.py` | Demo + verificador de log |
| `tests/` | Testes automatizados |

## Boas práticas aplicadas
- Senha nunca é guardada nem logada (só hash com salt)
- Mesma mensagem de erro para "usuário não existe" e "senha errada" (anti-enumeração)
- Comparação de hash em tempo constante (`hmac.compare_digest`)
- SQL só com parâmetros (`?`) → sem SQL injection
- Papel lido do banco a cada requisição → mudança de papel/ban vale na hora
- Papel do usuário **nunca** vem do cliente (`register` sempre cria `user`)
- Entradas validadas e sem caracteres de controle; **escape o texto ao exibir no front** (anti-XSS)

## Limites conhecidos (bom citar na apresentação)
- Sessões ficam em memória (reiniciou, perdeu) — em produção: Redis/BD
- Cadeia de hash detecta edição no meio, mas não apagar o **final** do arquivo → guarde o último hash em outro lugar
- Regras são fixas em `RULES` (`lab/abuse.py`) — ajuste limites conforme o tráfego real
- Contagem de abuso em memória, por processo

## Plugar no Evalon
Importe `Lab` e chame nas rotas do backend: `login` → `post_review` → `delete_review`.
Cada ação já passa por permissão + detecção de abuso + auditoria.
