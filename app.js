(function () {
  "use strict";

  const $ = id => document.getElementById(id);
  const STAGES = [
    "Сдвиг и аффинные",
    "Перестановки",
    "Полиалфавитные",
    "Автоключ",
    "Хилл",
    "Диграфические",
    "Фракционные",
    "Подстановка"
  ];
  const MAX_CORPUS_BYTES = 450_000;
  const MODEL_DIM = 32;
  const MODEL_EXPERTS = 4;
  const MODEL_TOP_K = 2;
  const MODEL_CONTEXT = 64;

  let engine = null;
  let profiles = {};
  let corpora = {};
  let attackTimer = 0;
  let attackRun = 0;
  let modelReady = false;
  let modelLang = -1;

  function notice(id, message, kind) {
    const element = $(id);
    element.textContent = message || "";
    element.className = `notice${kind ? ` ${kind}` : ""}`;
  }

  function setEngineState(message, kind) {
    $("engineStatus").textContent = message;
    $("engineLed").className = `led${kind ? ` ${kind}` : ""}`;
  }

  function selectedLanguage(id = "language") {
    return Number($(id).value);
  }

  function refreshProfile() {
    const lang = selectedLanguage();
    const profile = profiles[lang];
    $("corpusLetters").textContent = profile ? profile.letters.toLocaleString("ru-RU") : "—";
    $("corpusWords").textContent = profile ? profile.words.toLocaleString("ru-RU") : "—";
    $("corpusLang").textContent = profile ? WasmCipherEngine.LANGUAGES[lang] : "—";
    $("profileState").textContent = profile ? "готов" : "не загружен";
    $("solveBtn").disabled = !engine;
    $("loadCorpusBtn").disabled = !engine;
    $("trainModelBtn").disabled = !engine || !profile || profile.letters < MODEL_CONTEXT + 2;
    $("resetModelBtn").disabled = !engine || !modelReady;
    updateModelDisplay();
  }

  function updateModelDisplay() {
    if (!engine || !modelReady) {
      $("modelState").textContent = "не обучена";
      $("modelEpochs").textContent = "0";
      $("modelLoss").textContent = "—";
      return;
    }
    const ex = engine.exports;
    $("modelState").textContent = ex.net_gate_ready(modelLang) ? "готова" : "калибровка";
    $("modelEpochs").textContent = String(ex.net_epochs());
    const count = ex.net_hist_len();
    $("modelLoss").textContent = count >= 7 ? ex.net_hist_at(count - 6).toFixed(3) : "—";
  }

  async function loadWasm() {
    try {
      const base64 = $("wasm-b64").textContent.trim();
      if (!base64) throw new Error("В index.html нет встроенного WASM. Выполните build_wasm.sh.");
      engine = await WasmCipherEngine.fromBase64(base64);
      $("abiVersion").textContent = String(engine.exports.abi_version());
      $("memorySize").textContent = `${Math.round(engine.memory.buffer.byteLength / 1024 / 1024)} МБ`;
      setEngineState("Ядро готово", "ok");
      refreshProfile();
      notice("solverNotice", "Загрузите языковой корпус для запуска анализа.", "");
    } catch (error) {
      setEngineState("Ошибка загрузки", "error");
      notice("solverNotice", error.message || String(error), "error");
    }
  }

  function preserveProfiles(textByLanguage) {
    if (!engine) throw new Error("WASM-ядро ещё не загружено.");
    const encodedSize = new TextEncoder().encode(textByLanguage).length;
    if (encodedSize > MAX_CORPUS_BYTES) throw new Error("Корпус превышает лимит 450 КБ.");
    const lang = selectedLanguage();
    const nextCorpora = { ...corpora, [lang]: textByLanguage };
    const rebuilt = engine.rebuildProfiles(nextCorpora);
    corpora = nextCorpora;
    profiles = rebuilt;
    modelReady = false;
    modelLang = -1;
    refreshProfile();
    return profiles[lang];
  }

  async function handleLoadCorpus() {
    const source = $("corpusText").value.trim();
    if (!source) {
      notice("corpusNotice", "Сначала вставьте текст или выберите TXT-файл.", "error");
      return;
    }
    $("loadCorpusBtn").disabled = true;
    notice("corpusNotice", "Строю словарь и n-граммы…", "");
    await new Promise(resolve => setTimeout(resolve, 0));
    try {
      const profile = preserveProfiles(source);
      notice("corpusNotice", `Профиль готов: ${profile.letters.toLocaleString("ru-RU")} букв, ${profile.words.toLocaleString("ru-RU")} слов.`, "success");
      notice("solverNotice", "Можно запускать автоматический разбор.", "success");
    } catch (error) {
      notice("corpusNotice", error.message || String(error), "error");
    } finally {
      $("loadCorpusBtn").disabled = !engine;
    }
  }

  function readCandidate(index, original, lang) {
    const ex = engine.exports;
    const { SCRATCH, META } = WasmCipherEngine.OFF;
    const length = ex.cand_get(index, SCRATCH, META);
    if (length <= 0) return null;
    const letters = engine.readBytes(SCRATCH, length);
    const nameOffset = Math.max(0, Math.floor(engine.readF64(META + 64)));
    ex.name_at(nameOffset, SCRATCH + 100_000);
    return {
      name: engine.readCString(SCRATCH + 100_000, 512),
      text: engine.formatText(original, letters, lang),
      score: engine.readF64(META),
      coverage: engine.readF64(META + 8),
      trigram: engine.readF64(META + 40),
      kind: engine.readF64(META + 48),
      letters
    };
  }

  function scoreWithModel(letters, lang) {
    const ex = engine.exports;
    if (!modelReady || modelLang !== lang || !ex.net_gate_ready(lang)) return null;
    const { CT, SCRATCH } = WasmCipherEngine.OFF;
    const step = MODEL_CONTEXT - 1;
    const windows = Math.min(6, Math.max(1, Math.ceil(letters.length / step)));
    let total = 0;
    let used = 0;
    for (let i = 0; i < windows; i++) {
      const start = windows === 1 ? 0 : Math.floor(i * Math.max(0, letters.length - MODEL_CONTEXT) / (windows - 1));
      const length = Math.min(MODEL_CONTEXT, letters.length - start);
      if (length < 3) continue;
      engine.writeBytes(CT, letters.subarray(start, start + length));
      const tokenCount = ex.tok_encode(CT, length, SCRATCH);
      if (tokenCount < 3) continue;
      total += ex.net_pass(SCRATCH, tokenCount, 0, 0) / 1_000_000;
      used++;
    }
    return used ? total / used : null;
  }

  function renderCandidates(original, lang, top) {
    const ex = engine.exports;
    const list = $("candidates");
    list.replaceChildren();
    const count = Math.min(top, ex.cand_count());
    const candidates = [];
    for (let i = 0; i < count; i++) {
      const candidate = readCandidate(i, original, lang);
      if (!candidate) continue;
      candidate.nn = scoreWithModel(candidate.letters, lang);
      candidates.push(candidate);
    }
    if (candidates.some(item => item.nn !== null)) {
      candidates.sort((a, b) => {
        if (a.nn === null) return 1;
        if (b.nn === null) return -1;
        return a.nn - b.nn;
      });
    }

    $("resultCount").textContent = candidates.length
      ? `${candidates.length} кандидатов${candidates.some(item => item.nn !== null) ? " · ранжированы моделью" : ""}`
      : "Кандидатов пока нет";
    for (const candidate of candidates) {
      const card = document.createElement("article");
      card.className = "candidate";
      const head = document.createElement("div");
      head.className = "candidate-head";
      const title = document.createElement("strong");
      title.textContent = candidate.name;
      const score = document.createElement("small");
      score.textContent = `триграммы ${candidate.trigram.toFixed(3)} · слова ${Math.round(candidate.coverage * 100)}%`;
      head.append(title, score);
      const pre = document.createElement("pre");
      pre.textContent = candidate.text;
      const details = document.createElement("small");
      details.textContent = candidate.nn === null
        ? `оценка n-грамм: ${candidate.score.toFixed(2)}`
        : `оценка n-грамм: ${candidate.score.toFixed(2)} · ошибка модели: ${candidate.nn.toFixed(3)}`;
      card.append(head, pre, details);
      list.append(card);
    }
  }

  function stopAttack(message = "Разбор остановлен.") {
    attackRun++;
    clearTimeout(attackTimer);
    $("cancelBtn").classList.add("hidden");
    $("attackProgress").classList.add("hidden");
    $("solveBtn").disabled = !engine;
    notice("solverNotice", message, "");
  }

  function runAttackTick(runId, original, lang, top, stageBefore) {
    if (runId !== attackRun) return;
    const ex = engine.exports;
    try {
      const done = ex.attack_tick(250, 4, 5000, 18, 0.08, 1, top, 16, 5, 12, 0.12);
      const stage = ex.attack_stage();
      const percent = done ? 100 : Math.min(99, Math.round(stage / STAGES.length * 100));
      const label = done ? "Готово" : `${STAGES[Math.min(stage, STAGES.length - 1)] || "Обработка"} · ${ex.attack_iters().toLocaleString("ru-RU")} итераций`;
      $("attackStage").textContent = label;
      $("attackPercent").textContent = `${percent}%`;
      $("attackMeter").style.width = `${percent}%`;
      if (stage !== stageBefore || done) renderCandidates(original, lang, top);
      if (done) {
        $("cancelBtn").classList.add("hidden");
        $("solveBtn").disabled = false;
        notice("solverNotice", `Разбор завершён. Найдено кандидатов: ${ex.cand_count()}.`, "success");
        return;
      }
      attackTimer = setTimeout(() => runAttackTick(runId, original, lang, top, stage), 0);
    } catch (error) {
      stopAttack(error.message || String(error));
      notice("solverNotice", error.message || String(error), "error");
    }
  }

  function handleSolve() {
    if (!engine) return;
    const original = $("ciphertext").value;
    const lang = selectedLanguage();
    const profile = profiles[lang];
    if (!profile) {
      notice("solverNotice", "Для выбранного языка сначала загрузите корпус.", "error");
      return;
    }
    let letters;
    try {
      letters = engine.normalize(original, lang);
      if (letters.length < 16) throw new Error("Для автоматического разбора нужно не меньше 16 букв.");
      const { CT } = WasmCipherEngine.OFF;
      engine.writeBytes(CT, letters);
      engine.exports.attack_start(CT, letters.length, lang);
    } catch (error) {
      notice("solverNotice", error.message || String(error), "error");
      return;
    }
    const top = Number($("attackTop").value);
    const runId = ++attackRun;
    $("solveBtn").disabled = true;
    $("cancelBtn").classList.remove("hidden");
    $("attackProgress").classList.remove("hidden");
    $("attackMeter").style.width = "0%";
    $("attackPercent").textContent = "0%";
    $("attackStage").textContent = "Старт";
    $("candidates").replaceChildren();
    $("resultCount").textContent = "Поиск кандидатов…";
    notice("solverNotice", "Ищу решения в WASM-ядре…", "");
    runAttackTick(runId, original, lang, top, -1);
  }

  function parseKey(kind, text, lang) {
    const alphabet = WasmCipherEngine.ALPHABETS[lang];
    if (kind === "caesar" || kind === "rail" || kind === "scytale") {
      const value = Number(text);
      if (!Number.isInteger(value)) throw new Error("Для выбранного метода нужен целый числовой параметр.");
      if ((kind === "rail" || kind === "scytale") && value < 2) throw new Error("Количество рядов/столбцов должно быть не меньше 2.");
      if (kind === "rail" && value > 1000) throw new Error("Количество рядов слишком велико.");
      if (kind === "scytale" && value > 20_000) throw new Error("Количество столбцов слишком велико.");
      return [((value % alphabet.length) + alphabet.length) % alphabet.length];
    }
    if (kind === "atbash") return [];
    const normalized = engine.normalize(text, lang);
    if (!normalized.length) throw new Error("Ключ не содержит символов выбранного алфавита.");
    if (kind === "columnar" && normalized.length < 2) throw new Error("Ключ перестановки должен содержать не менее двух букв.");
    return Array.from(normalized);
  }

  function handleTransform() {
    if (!engine) return;
    const input = $("toolInput").value;
    const kind = $("cipherKind").value;
    const lang = selectedLanguage("toolLanguage");
    const decrypt = $("direction").value === "decrypt" ? 1 : 0;
    const { CT, T1, KEY, MAP } = WasmCipherEngine.OFF;
    const alphabet = WasmCipherEngine.ALPHABETS[lang];
    try {
      const source = engine.normalize(input, lang);
      if (!source.length) throw new Error("Текст не содержит букв выбранного алфавита.");
      const key = parseKey(kind, $("toolKey").value.trim(), lang);
      engine.writeBytes(CT, source);
      if (key.length) engine.writeBytes(KEY, Uint8Array.from(key));
      const ex = engine.exports;
      const n = source.length;
      if (kind === "caesar") ex.caesar(CT, n, T1, key[0], decrypt, alphabet.length);
      else if (kind === "vigenere") ex.poly(CT, n, T1, KEY, key.length, 0, decrypt, alphabet.length, 0);
      else if (kind === "rail") ex.rail(CT, n, T1, key[0], decrypt);
      else if (kind === "scytale") ex.scyt(CT, n, T1, key[0], decrypt);
      else if (kind === "columnar") ex.coltr(CT, n, T1, KEY, key.length, decrypt);
      else if (kind === "atbash") {
        engine.writeBytes(MAP, Uint8Array.from({ length: alphabet.length }, (_, i) => alphabet.length - i - 1));
        ex.subst(CT, n, T1, MAP, 0, alphabet.length);
      }
      const result = engine.readBytes(T1, n);
      $("toolOutput").value = engine.formatText(input, result, lang);
      notice("toolNotice", "Преобразование выполнено локально.", "success");
    } catch (error) {
      notice("toolNotice", error.message || String(error), "error");
    }
  }

  function tokenizeAlphabet(lang) {
    const ex = engine.exports;
    const { KEY } = WasmCipherEngine.OFF;
    const size = WasmCipherEngine.ALPHABETS[lang].length;
    const symbols = Uint8Array.from({ length: size }, (_, i) => i);
    engine.writeBytes(KEY, symbols);
    ex.tok_reset(0);
    for (let i = 0; i < size; i++) ex.tok_add(KEY + i, 1);
    return ex.tok_vocab();
  }

  function evaluateModelWindow(sourceOffset, sourceLength, lang, mode) {
    const ex = engine.exports;
    const { T1, SCRATCH } = WasmCipherEngine.OFF;
    const length = Math.min(MODEL_CONTEXT, sourceLength);
    const start = Math.floor(Math.random() * (sourceLength - length + 1));
    if (mode === "random") {
      engine.writeBytes(T1, Uint8Array.from({ length }, () => Math.floor(Math.random() * WasmCipherEngine.ALPHABETS[lang].length)));
      ex.tok_encode(T1, length, SCRATCH);
    } else {
      const sample = engine.readBytes(sourceOffset + start, length);
      if (mode === "shuffled") {
        for (let i = sample.length - 1; i > 0; i--) {
          const j = Math.floor(Math.random() * (i + 1));
          [sample[i], sample[j]] = [sample[j], sample[i]];
        }
        engine.writeBytes(T1, sample);
        ex.tok_encode(T1, length, SCRATCH);
      } else {
        ex.tok_encode(sourceOffset + start, length, SCRATCH);
      }
    }
    return ex.net_pass(SCRATCH, length, 0, 0) / 1_000_000;
  }

  async function trainModel() {
    if (!engine) return;
    const lang = selectedLanguage();
    const profile = profiles[lang];
    if (!profile) {
      notice("modelNotice", "Загрузите языковой профиль перед обучением модели.", "error");
      return;
    }
    if (profile.letters < MODEL_CONTEXT + 2) {
      notice("modelNotice", `Для модели нужно не менее ${MODEL_CONTEXT + 2} букв корпуса.`, "error");
      return;
    }
    const ex = engine.exports;
    const { SCRATCH } = WasmCipherEngine.OFF;
    const batches = Number($("modelBatches").value);
    const learningRate = 0.0007;
    const size = tokenizeAlphabet(lang);
    ex.net_reset();
    const parameterCount = ex.net_build(MODEL_DIM, size, MODEL_EXPERTS, MODEL_TOP_K, MODEL_CONTEXT + 1);
    if (parameterCount < 1) {
      notice("modelNotice", "Не удалось разместить модель в WASM-арене.", "error");
      return;
    }
    ex.net_cfg(1, 1, 1, 1, 1, 0.9, 0.9, 0.02, 1, 0.01);
    modelReady = false;
    $("trainModelBtn").disabled = true;
    $("resetModelBtn").disabled = true;
    $("modelProgress").classList.remove("hidden");
    notice("modelNotice", `Модель создана: ${parameterCount.toLocaleString("ru-RU")} параметров. Обучение…`, "");
    let totalLoss = 0;
    const { sourceOffset, letters } = profile;
    try {
      for (let i = 0; i < batches; i++) {
        const start = Math.floor(Math.random() * (letters - MODEL_CONTEXT));
        const encoded = ex.tok_encode(sourceOffset + start, MODEL_CONTEXT, SCRATCH);
        if (encoded !== MODEL_CONTEXT) throw new Error("Ошибка токенизации обучающего окна.");
        const loss = ex.net_train_window(SCRATCH, MODEL_CONTEXT, learningRate, 1) / 1_000_000;
        totalLoss += loss;
        const percent = Math.floor((i + 1) / batches * 100);
        $("modelProgressText").textContent = `Шаг ${i + 1} из ${batches}`;
        $("modelProgressPercent").textContent = `${percent}%`;
        $("modelMeter").style.width = `${percent}%`;
        if (i % 2 === 1) await new Promise(resolve => setTimeout(resolve, 0));
      }
      const trainingLoss = totalLoss / batches;
      const reference = Array.from({ length: 8 }, () => evaluateModelWindow(sourceOffset, letters, lang, false))
        .reduce((sum, value) => sum + value, 0) / 8;
      const shuffled = Array.from({ length: 4 }, () => evaluateModelWindow(sourceOffset, letters, lang, "shuffled"))
        .reduce((sum, value) => sum + value, 0) / 4;
      const random = Array.from({ length: 4 }, () => evaluateModelWindow(sourceOffset, letters, lang, "random"))
        .reduce((sum, value) => sum + value, 0) / 4;
      ex.net_epoch_done(trainingLoss, reference, trainingLoss, shuffled, 0);
      ex.net_set_cal(lang, reference, shuffled, shuffled, random);
      modelReady = true;
      modelLang = lang;
      updateModelDisplay();
      refreshProfile();
      const ready = ex.net_gate_ready(lang) !== 0;
      notice("modelNotice", ready
        ? `Обучение завершено. Ошибка корпуса ${reference.toFixed(3)}, случайной выборки ${random.toFixed(3)}.`
        : "Модель обучена, но калибровка пока не отделяет текст от случайной последовательности.", ready ? "success" : "");
    } catch (error) {
      ex.net_reset();
      ex.tok_reset(0);
      modelReady = false;
      refreshProfile();
      notice("modelNotice", error.message || String(error), "error");
    } finally {
      $("trainModelBtn").disabled = !profiles[lang];
      $("resetModelBtn").disabled = !modelReady;
    }
  }

  async function copyOutput() {
    const value = $("toolOutput").value;
    if (!value) {
      notice("toolNotice", "Нет результата для копирования.", "");
      return;
    }
    try {
      await navigator.clipboard.writeText(value);
      notice("toolNotice", "Результат скопирован.", "success");
    } catch (error) {
      notice("toolNotice", `Не удалось скопировать: ${error.message || error}`, "error");
    }
  }

  function bindEvents() {
    document.querySelectorAll("nav [data-tab]").forEach(button => {
      button.addEventListener("click", () => {
        document.querySelectorAll("nav [data-tab]").forEach(item => {
          item.setAttribute("aria-selected", String(item === button));
        });
        document.querySelectorAll("main > section[id^='tab-']").forEach(panel => {
          panel.classList.toggle("hidden", panel.id !== `tab-${button.dataset.tab}`);
        });
      });
    });
    $("loadCorpusBtn").addEventListener("click", handleLoadCorpus);
    $("solveBtn").addEventListener("click", handleSolve);
    $("cancelBtn").addEventListener("click", () => stopAttack());
    $("transformBtn").addEventListener("click", handleTransform);
    $("trainModelBtn").addEventListener("click", trainModel);
    $("copyOutputBtn").addEventListener("click", copyOutput);
    $("resetModelBtn").addEventListener("click", () => {
      if (!engine) return;
      engine.exports.net_reset();
      engine.exports.tok_reset(0);
      modelReady = false;
      modelLang = -1;
      refreshProfile();
      notice("modelNotice", "Модель сброшена.", "");
    });
    $("language").addEventListener("change", refreshProfile);
    $("toolLanguage").addEventListener("change", () => notice("toolNotice", "", ""));
    $("corpusFile").addEventListener("change", async event => {
      const file = event.target.files && event.target.files[0];
      if (!file) return;
      if (file.size > MAX_CORPUS_BYTES) {
        notice("corpusNotice", "TXT-файл больше лимита 450 КБ.", "error");
        event.target.value = "";
        return;
      }
      try {
        $("corpusText").value = await file.text();
        notice("corpusNotice", `Файл загружен: ${file.name}. Нажмите «Обучить языковой профиль».`, "");
      } catch (error) {
        notice("corpusNotice", `Не удалось прочитать файл: ${error.message || error}`, "error");
      }
    });
    $("cipherKind").addEventListener("change", () => {
      const kind = $("cipherKind").value;
      $("toolKey").disabled = kind === "atbash";
      $("toolKey").placeholder = kind === "caesar" || kind === "rail" || kind === "scytale"
        ? "Целое число"
        : kind === "atbash" ? "Не требуется" : "Ключевое слово";
    });
  }

  bindEvents();
  $("transformBtn").disabled = true;
  loadWasm();
})();
