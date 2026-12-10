# nemesiis-hunter

Ferramentas defensivas para encontrar sinais de exploração do **NemesIIS (CVE-2026-142748)** em servidores Microsoft IIS com ASP.NET sobre .NET Framework.

Mantido pela equipe da [Vantico](https://vantico.com.br). Leia o artigo completo com a explicação técnica no nosso blog: [NemesIIS: como funciona a falha do IIS e como descobrir se você foi atacado](https://vantico.com.br/nemesiis-cve-2026-142748-iis-aspnet/).

> Este repositório não contém exploit. Tudo aqui lê logs e o estado do servidor.

## O que é o NemesIIS

Uma falha de execução remota de código sem autenticação no pipeline do ASP.NET clássico, acessível pelo IIS. Uma única requisição GET basta. Foi corrigida pela Microsoft nas atualizações do .NET Framework de 8 de dezembro de 2026, entrou no catálogo KEV da CISA em 9 de dezembro e já está sendo explorada.

| Item | Valor |
|---|---|
| CVE | CVE-2026-142748 |
| CVSS 3.1 | 9.8 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H) |
| CWE | CWE-94, injeção de código |
| Componente | System.Web, compilação dinâmica do ASP.NET |
| Afetados | .NET Framework 3.5, 4.6.2 a 4.7.2, 4.8 e 4.8.1 no IIS, Windows Server 2012 a 2025 |
| Não afetados | ASP.NET Core e .NET 5 ou superior |
| Correção | Atualização do .NET Framework de dezembro/2026 **seguida de reinício** |

## Conteúdo

| Arquivo | Para que serve |
|---|---|
| `nemesiis_hunter.py` | Varre logs W3C do IIS (`u_ex*.log`, também `.gz`) e pontua requisições suspeitas |
| `scripts/Test-NemesIIS.ps1` | Roda no servidor: checa ASP.NET, versão do .NET, patches, reboot pendente, alvos no WinSxS, processos filhos do `w3wp.exe` e artefatos em `C:\Windows\Temp` |
| `sigma/nemesiis_iis_request.yml` | Regra Sigma para logs do IIS |
| `sigma/nemesiis_w3wp_child.yml` | Regra Sigma para criação de processo a partir do `w3wp.exe` |
| `tests/` | Log sintético e testes unitários |

## Uso rápido

### Varredura de logs

Requer Python 3.8 ou superior, sem dependências.

```bash
python3 nemesiis_hunter.py C:\inetpub\logs\LogFiles
python3 nemesiis_hunter.py ./logs --min-score 40 --csv achados.csv --json achados.json
```

O código de saída é `2` quando há achado de severidade alta ou crítica, o que facilita usar em automação.

Exemplo de saída:

```
[CRITICA] score=120 2026-12-09 10:47:30 203.0.113.77 GET status=200
          uri: /:%E2%80%9D,1)%E2%80%A8/(X(A))/.../.../.../Windows/WinSxS/amd64_aspnet_webadmin_.../default.aspx
            * alvo WinSxS aspnet_webadmin
            * token de sessao cookieless no caminho
            * 3 segmentos com tres ou mais pontos
            * delimitadores Unicode: U+201D aspa direita, U+2028 separador de linha (veio codificado na URL)
            * sem User-Agent
```

### Checagem no servidor

Em um PowerShell como administrador:

```powershell
.\scripts\Test-NemesIIS.ps1
.\scripts\Test-NemesIIS.ps1 -EnableAudit -Days 14
```

`-EnableAudit` coloca uma SACL de leitura nos `default.aspx` do `aspnet_webadmin` dentro do WinSxS. Depois disso, um evento 4663 com o `w3wp.exe` lendo esses arquivos é o sinal mais confiável de tentativa de exploração, porque nenhuma aplicação normal toca neles.

## O que o scanner procura

| Sinal | Peso | Por quê |
|---|---|---|
| Caminho com `WinSxS` e `aspnet_webadmin` | 40 | O exploit mira páginas `.aspx` dormentes que vêm com o Windows |
| `default.aspx` no fim do caminho WinSxS | 10 | Arquivo alvo |
| Três ou mais segmentos `/.../` | 20 | Travessia que passa pela checagem legada de caminho |
| Token cookieless `/(X(...))/` | 15 | Dessincroniza caminho e query entre IIS e ASP.NET |
| Aspas tipográficas ou U+2028 | 20 | Quebram o contexto de string no compilador |
| `,1)` logo depois de uma aspa | 10 | Marca vista nas requisições reais |
| URI com mais de 259 caracteres | 10 | Força o fallback da validação de caminho |
| Leitura de `o_XXXXXX.txt` | 30 | Segunda etapa do loader, que lê a saída do comando |
| Mesmo IP leu `o_` depois de mirar o WinSxS | 40 | Fecha o ciclo de execução |
| Rajada com pastas WinSxS diferentes | 15 | O atacante tenta várias builds do Windows em sequência |
| Sem User-Agent | 5 | Comum nas ferramentas usadas até agora |

Severidade: crítica a partir de 70, alta a partir de 40, média a partir de 20.

**Atenção com o status HTTP.** Já houve exploração com sucesso registrada como 500, e um 404 em caminho forjado não prova que o servidor está corrigido. Por isso o scanner ignora o status na pontuação.

## Testes

```bash
python3 -m unittest discover -s tests -v
```

## Se encontrar algo

1. Isole o servidor ou tire ele da internet.
2. Preserve os logs do IIS, os arquivos `o_*.txt` e os eventos do Windows antes de qualquer limpeza.
3. Aplique a atualização do .NET Framework e reinicie.
4. Procure webshells `.aspx` novos, contas criadas e tarefas agendadas.
5. Troque credenciais do Application Pool e de contas de serviço, e gere novas `machineKey` do ASP.NET.
6. Considere reconstruir o servidor.

## Referências

* Searchlight Cyber, aviso original: https://www.slcyber.io/research/nemesiis
* Huntress, exploração observada: https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
* Unit 42, análise técnica: https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/
* Tenable, FAQ: https://www.tenable.com/blog/cve-2026-142748-nemesiis-faq-remote-code-execution-in-microsoft-iis-asp-net-framework
* watchTowr: https://watchtowr.com/intelligence/nemesiis-microsoft-iis-remote-code-execution-cve-2026-142748/

## Licença

MIT. Use, adapte e compartilhe. Se melhorar alguma detecção, abra um pull request.
