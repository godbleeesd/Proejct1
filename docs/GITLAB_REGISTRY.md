# Проверка локального GitLab Container Registry

Registry слушает `http://gitlab:5050` внутри Docker-сети `gitlab-local_default`. Адрес выдачи токенов — `http://gitlab:8929/jwt/auth`. Порт Registry не опубликован на Windows. Клиенты за пределами этой сети не могут использовать этот адрес. HTTP предназначен только для этой локальной сети. Для внешнего доступа нужен отдельный адрес с TLS.

В GitLab Omnibus включение сохранено в томе конфигурации, в `/etc/gitlab/gitlab.rb`. Резервная копия до изменения — `/etc/gitlab/gitlab.rb.pre-local-registry`.

Для прогона выберите рабочую ветку в GitLab CI и укажите `REGISTRY_CHECK=true`. В этом режиме выполняются только два задания.

1. `registry-check-build` собирает цель Dockerfile `standard` через Kaniko с обычными правами Runner. Для авторизации используются переменные текущего задания GitLab. Образ публикуется под тегом `registry-check-$CI_COMMIT_SHA`. Дайджест сохраняется как артефакт.
2. `registry-check-verify` повторно читает манифест и конфигурацию из Registry, проверяет их дайджесты, точку входа sbomfuzz и отсутствие установщика Claude в истории слоёв.

Режим проверки не перезаписывает `latest`. Штатное задание `build-image` по-прежнему использует Docker-in-Docker. Проверка не меняет его настройки и не проверяет получение образа по внутреннему адресу Registry демоном Docker Desktop.

Проверка ветки `codex/gitlab-registry-build` на коммите `692c41f` завершилась успешно. Registry вернул манифест с дайджестом `sha256:99016874a2412cc85fcbe020c100ad58176cfc924d855b83b8bab961d23e61b9`. [GitLab CI, пайплайн №39](http://localhost:8929/security/sbomfuzz/-/pipelines/39)
