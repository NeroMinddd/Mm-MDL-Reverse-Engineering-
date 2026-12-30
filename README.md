# Mm-MDL-Reverse-Engineering-
Static reverse engineering of the kernel's Mm component in an "information vacuum" using assembly language

**English Version** 

Coming soon☺️

**Russian Version** 

**MmProbeAndLockPages** 
1) Контракты аргументов и оговорка по ранним заметкам
в начале реверса я перепутал аргументы местами и решил, что первым параметром передается MDL, потому что в вызовах рядом фигурировали поля буфера и размера. позже уточнил по контексту передачи: первым аргументом (rcx, локальный var_b8) идет структура контекста операции на стеке, а вторым (rdx / rsi) уже сам MDL

в MiProbeAndLockPrepare из этого следует разбор параметров: r8d читает (rsi+0x2c) (смещение внутри страницы), r9d берет sword (rsi+0x28) (размер), var_c8 ставится в 0x1, а add r8, (rsi+0x20) собирает базовый адрес буфера с учетом смещения, поля MDL разложились так: +0x10 EPROCESS, +0x18 MappedSystemVa, +0x20 StartVa, +0x28 ByteCount, +0x2c ByteOffset, +0x30 массив PFN. В var_b8 закрепились +0x08 (адрес без смещения), +0x30 (прочитанный PTE или слот записи), +0x40 (MDL), +0x48 (режим/флаги), +0x50 (gs:0x188, текущий поток) и +0x68 (структура рабочего набора или сессии).

по gs:0x188 -> +0xb8 сначала возникла гипотеза про системный флаг инициализации процессора, потому что смещение читалось в связке с общим контекстом выполнения. после сверки с PsInitialSystemProcess в MiChargeFullProcessCommitment версия отпала: это указатель на EPROCESS текущего процесса.

2) Поиск и валидация диапазона (VAD)
После подготовки пакета разбор ушел в дерево VAD (EPROCESS + 0x560). а MiObtainReferencedVadEx внутри виден атомарный инкремент счетчика ссылок узла, поэтому сложилась гипотеза умного указателя с обвалом в BSOD при нулевом счетчике, а rsp+0x68 зафиксировался как статус блокировки или спинлока.
VAD (MiLocateAddress): ![MiLocateAddress](screenshots/MiLocateAddress.png)

в MiLocateAddress сдвиг shr r8, 0xc отбрасывает смещение страницы и переводит адрес в VPN, после чего в узле r15 собираются 40-битные StartingVpn (+0x18/+0x20), EndingVpn (+0x1c/+0x21), CommitCharge (+0x34/+0x22 с проверкой < 0x7fffffffd) и маска защиты 0x70 по +0x30. дальше MiVadPureReserve делает двойное разыменование VAD + 0x48 -> +0x00, от чего логично разделить MEM_COMMIT и пустой резерв MEM_RESERVE.
Резерв/проверки VAD (MiVadPureReserve): ![MiVadPureReserve](screenshots/MiVadPureReserve.png)

3) Подготовка VM и рабочего набора
в MiInitializeProbePacketVm сравнение с 0xffff800000000000 сразу отсекает user-mode от kernel-mode. Переход к PDE (0xfffff6fb40000000, shr 0x12), вырезка 36-битного PFN, шаг 0x30 по MmPfnDatabase (0xfffffde000000000), сборка родительского PTE, выборка из 16-байтного массива или PsInitialSystemProcess (0x10000000001), вырезка 3-битного (shr rdi, 0x12, маска 0x7) и 10-битного (0x3ff) индексов приводят к записи в (rbx+0x68).

по блокировке рабочего набора MiLockProbePacketWorkingSet поднимает cr8 до 2 (сохраняя старое значение в (rbx+0x4c)), проверяет (rbx+0x48) & 0xf == 1 и EPROCESS + 0x280, затем взводит бит 0x10. в MiUnlockProbePacketWorkingSet идет зеркальный откат блокировки и восстановление cr8 из (rbx+0x4c).
Рабочий набор (MiLockProbePacketWorkingSet): ![MiLockProbePacketWorkingSet](screenshots/MiLockProbePacketWorkingSet.png)

4) Главный цикл: MiProbeAndLockPacket и MiProbePacketContended
В начале MiProbeAndLockPacket проверки (rbx+0x48) на 0x40 и 0x20 задают ветвление: при 0x40 подтягивается адрес из (rbx+0x38), иначе текущий адрес сверяется с границами (rbx+0x98) и (rbx+0xa0). Счетчик bpl проверяется на 0x3f и 0x0f, а при bpl == 63 и ebp != 0 вызывается MiProbePacketContended. Там при ненулевом (rcx+0x28) идет MiPageTableLockIsContended (диапазон 0xfffff6fb7dbed000..fff, сдвиг shr r8, 0x3 с маской 0x1ff, очередь в gs:0x20 + 0x9c40).

сначала я предположил, что сравнение (rbx+0x18) и (rbx+0x20) через jbe проверяет, не изменился ли лок, потому что рядом крутились проверки конкуренции. позже гипотезу отбросил: для проверки состояния лока в многопоточном коде нужен lock cmpxchg, а обычный cmp + jbe по qword указывает на курсор и верхнюю границу цикла.

Похожая поправка случилась на хвосте MiProbeAndLockPacket : сначала показалось, что там инкрементируется один счетчик локов и декрементируется другой, но по регистрам цикл пишет PFN в массив MDL по (rbx+0x38) и двигает (rbx+0x8) и (rbx+0x18). Внутри самой итерации вызывается MiLockPageLeafPageTable (14028e08c), при необходимости отрабатывают MiProbeLeafPteAccess, MiFaultInProbeAddress и MiSetProbePagesAhead, PFN пишется в (rbx+0x88), после чего вызывается MiProbeLockFrame (14028dff5).
Конкуренция в цикле (MiProbePacketContended): ![MiProbePacketContended](screenshots/MiProbePacketContended.png)

5) Блокировка таблиц страниц: MiLockPageLeafPageTable и MiFastLockLeafPageTable
В MiLockPageLeafPageTable проход по 4 уровням (var_48..var_30) с маской 0x7ffffffff8 и базой 0xfffff68000000000 объяснил сравнение (rsi+0x28) с вычисленным адресом: сначала казалось странным сверять два поля из одного контекста, но при совпадении мы уже держим нужный лок и пропускаем повторный захват. при расхождении вызывается MiUnlockPageTable и сбрасывается флаг в (rsi+0x48). для диапазона 0xfffff6fb7dbed000..0xfffff6fb7dbed7f8 проверяются Present, Accessed, Dirty и Write, а теневой/KPTI бит 0x20 из EPROCESS + 0x508 переносится в рабочий PTE.

в MiFastLockLeafPageTable границы 0xfffff68000000000..0xfffff6ffffffffffff ведут в KeBugCheckEx (0x1380), тег (rcx+0xb8) разбирается по значениям 7, 1, 5, 3, а на быстром пути используется плоская массив, схожий на некую таблицу состояний.Ключевая архитектурная оптимизация здесь это агрессивная битовая упаковка без выделения отдельных структур блокировки на каждую таблицу страниц: через серию сдвигов и масок 64-битный адрес сворачивается в компактное 2-байтное представление, объединяющее индекс адреса в таблице и статус лока. По ходу разбора из-за арифметики с умножением на 5 сначала возникла гипотеза о 5-битном статусе внутри этих двух байт, но после более точного анализа сдвигов и масок выяснилось, что под состояние записи выделен именно 2 битный слот. Это позволяет проверять и менять статус лока атомарно за одну инструкцию в пределах L1 кэша, а саму функцию удалось закрыть по контракту возвращаемых кодов 0 и 2.
Таблицы страниц (MiFastLockLeafPageTable): ![MiFastLockLeafPageTable](screenshots/MiFastLockLeafPageTable.png)

6) Фиксация кадра: MiProbeLockFrame
Сначала я прикинул шаг в MmPfnDatabase как 4 * 16 = 64 и принял 0x10000000000 за проверку терабайтного размера, а 0x3fffffffffffffff за обнуление младших битов. По инструкциям разбор выправился: база 0xffffde0000000000 индексируется с шагом 0x30 (48 байт), а константы работают как битовые маски и флаги.

Захват 63-го бита (rbx+0x18) идет через lock bts qword (rbx+0x18), 0x3f, при конкуренции включается спин-цикл с HvlLongSpinCountMask и HvlEnlightenments. Далее проверяются (rbx+0x22) & 7, порог 0x7fff по (rbx+0x20), бит 0x35, совпадение раздела с MiSystemPartition и счетчик (rdx+0x8b9c). На успешном пути растет счетчик удержания в младших 16 битах (rbx+0x20), после чего 63-й бит сбрасывается через lock and qword (rbx+0x18), 0x7fffffffffffffff, а ветка 0x14028e720 снимает захват, инкрементирует data_140e2fb0c и возвращает 0xc0000005.
Фиксация кадра (MiProbeLockFrame): ![MiProbeLockFrame](screenshots/MiProbeLockFrame.png)

7) Завершение и очистка в MmProbeAndLockPages
После возврата из MiProbeAndLockPacket (14028d94e) снимается queued spinlock (KxReleaseQueuedSpinLock), чистятся биты в data_140e2eaac и освобождается рабочий сет (MiUnlockWorkingSetShared). При включенном MmTrackLockedPages вызывается MiAddMdlTracker, а при откатах срабатывают MmUnlockPages или MmUnlockPhysicalPagesByVa с правкой MmTrackLockedPages_2 + 0x290. В финале возвращается commit (MiReturnFullProcessCommitment), освобождается VAD (MiUnlockAndDereferenceVad) и по edi выбирается RtlRaiseStatus либо эпилог с retn.
Снятие лока (MiUnlockWorkingSetSharedInProbeAndLock): ![MiUnlockWorkingSetSharedInProbeAndLock](screenshots/MiUnlockWorkingSetSharedInProbeAndLock.png)

8) Открытые участки
Не до конца раскрыта логика бокового блока 0x14028e796 внутри MiProbeLockFrame после отклонений по MiSystemPartition или (rdx+0x8b9c).
Не зафиксировано точное ветвление MmTrackLockedPages на пути успеха в финале MmProbeAndLockPages
Финал/трекинг (MiProbeLockEnd): ![MiProbeLockEnd](screenshots/MiProbeLockEnd.png)

**MmMapLockedPagesSpecifyCache**

Сначала показалось, что в MiFillSystemPtes мы делим PFN на 32 и смотрим флаги/статус, но по факту там shr ecx, 0x10, маски 0xc0/0x80 и проверки владельца (gs:0x188). Идея про индексы таблиц и перезапись самого PFN тоже отпала: мутации байтов на стеке не ломают основной путь, а в цикле по шагу 0x30 собирается PTE и пишется в слот PTE (mov qword [r12], rbx, шаг +0x8).   

На happy path после MiFillSystemPtes развилка js уводит в откат/BSOD (MiReleasePtes, MiIssueNoPtesBugcheck), а test r8b, 0x1 / je 0x1402bec96 — в пост обработку  и опциональный MiInsertPteTracker. Возвращаем не сырой результат резерва, а системный VA внутри окна с учётом смещения внутри страницы.   
Маппинг PTE (MmMapLockedPagesSpecifyCache): ![MmMapLockedPagesSpecifyCache](screenshots/MmMapLockedPagesSpecifyCache.png)

**IoAllocateMdl**

Первый аргумент (rcx -> rbp, r14d) - адрес буфера. 
Понятно по тому что к нему применяется маска 0xfffffffffffff000 (стирает младшие 12 бит смещения -> получаем чистый базовый адрес страницы, пишем в MDL + 0x20) и маска 0xfff (оставляет только младшие 12 бит смещения -> пишем в MDL + 0x2c)

второй - размер буфера в байтах (edx -> esi, пишем в MDL + 0x28, видно по тому что 32-битный dword напрямую кладем в структуру MDL)
структура MDL (rbx):
+0x00 = указатель на следующий MDL (зануляем перед заполнением)

+0x08 = размер самой структуры MDL (считаем из кол-ва страниц + 6 слов заголовка, сдвиг влево на 3, пишем как word)

+0x0a = флаги MDL (word)

+0x0c = номер ядра (берем dword из gs:0x1a4 и пишем word в +0x0c если выделяли сами через ExAllocatePool2, либо берем старое значение из [rbx] если достали из кэша)

+0x20 = базовый адрес страницы без смещения (понятно по маске 0xfffffffffffff000)

+0x28 = размер буфера (сюда кладется esi)

+0x2c = смещение внутри страницы (понятно по маске 0xfff)

GS:0x20 -> структура текущего ядра (понятно по тому что от него идем к локальным спискам памяти текущего процессора и проверяем состояние самого ядра)

GS:0x20 -> +0x830 - local LookAsideList, 0x838 - Global (понятно по тому что берем указатель из gs:0x20, проверяем первый адрес на валидность и суем в ExpInterlockedPopEntrySList)

GS:0x1a4 -> номер текущего ядра

0x830 -> +0x24 = Tag, +0x28 = Size, +0x2c = PoolType, +0x30 = Allocate func address (видно по тому как перед вызовом [r15+0x30] оттуда грузятся аргументы в ecx, r8d, edx)

ExpInterlockedPopEntrySList 1 arg + 0x8 first address (понятно по тому что берем первый адрес из целевого объекта, сбрасываем младшие 4 бита и получаем чистый адрес)

третий - флаг (идет в флаги MDL)

четвертый - в хелпере опциональный указатель на структуру (видно по тому что читается как 64-битный qword, проверяется test rax, rax и если не 0 уходим привязывать к нему MDL)

ViApiInitialized + 0x8 = флаг инициализации верификатора (вместе с KernelVerifier решает, можно ли брать из кэша или надо выделять напрямую)

**IoAllocateMdl**

Мы проверяем размер, если он меньше 184 мы проверяем инициализирован ли ViApiInitialized , если нет проверяем верифицированный ли KernelVerifier , если да то проверяем локальные LookAside списки на что указывает функция ExpInterlockedPopEntrySList , которая проверяет первый адрес из нашего целевого объекта и если он не равен нулю мы атомарно возвращаем этот список, если пуст локальный, делаем то же самое с глобальным (+0x838).
на это указывает то что мы берем это из системного регистра gs по смещению, увеличиваем счетчик обращений и вызываем функцию которая берет первый адрес из целевого объекта, аннулирует младшие 4 бита и получает чистый адрес, если он равен 0 то возвращаем NULL , если нет возвращаем его.
Если вернул ноль то увеличиваем счетчик промахов, передаем в локальную переменную статус возврата , в rax передаем r15+0x30

r15 = LookAside
edx = [r15 + 0x2c] (тип пула)
r8d = [r15 + 0x28] (размер)
ecx = [r15 + 0x24] (тег)
и вызываем функцию выделения из rax.
Если размер больше или верификатор мешает, идем выделять напрямую: проверяем байт DPC активности текущего ядра (в структуре из gs:0x20), если равен 0 то выделяем память через ExAllocatePool2 с тегом 0x206c644d ('Mdl '), пишем номер ядра из gs:0x1a4 в +0x0c и заполняем поля MDL.

IoAllocateMdl :
проверить размер -> меньше 184 -> проверить ViApiInitialized ≠ проверить KernelVerifier -> проверить локальные lookAside lists -> если нету проверить глобальные -> нету глобальных выделять через колбэк [r15+0x30] -> если размер большой или верификатор, проверить байт DPC текущего ядра, равен 0 -> выделять память через ExAllocatePool2 -> заполнить поля MDL -> если 4 аргумент не 0, привязать к нему
![IoAllocateMdl](screenshots/IoAllocateMdl.png)

