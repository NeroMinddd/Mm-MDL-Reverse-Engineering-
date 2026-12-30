# Mm-MDL-Reverse-Engineering-
Static reverse engineering of the kernel's Mm component in an "information vacuum" using assembly language

**English Version** 


# MmProbeAndLockPages

## 1) Argument contracts and clarification of earlier notes

At the beginning of the reverse engineering process, I mixed up the arguments and assumed that the MDL was passed as the first parameter, because buffer and size fields appeared in nearby calls. I later clarified this by examining the calling context: the first argument (rcx, local var_b8) is a structure representing the operation context on the stack, while the second argument (rdx / rsi) is the actual MDL.

In MiProbeAndLockPrepare, this leads to the following parameter interpretation: r8d reads (rsi+0x2c) (offset within the page), r9d takes a sword from (rsi+0x28) (size), var_c8 is set to 0x1, and add r8, (rsi+0x20) constructs the base buffer address taking the offset into account.

The MDL fields were identified as follows: +0x10 EPROCESS, +0x18 MappedSystemVa, +0x20 StartVa, +0x28 ByteCount, +0x2c ByteOffset, +0x30 PFN array.

The following fields were identified in var_b8: +0x08 (address without offset), +0x30 (read PTE or entry slot), +0x40 (MDL), +0x48 (mode/flags), +0x50 (gs:0x188, current thread), and +0x68 (working set or session structure).

Regarding gs:0x188 -> +0xb8, I initially formed a hypothesis that it was a system processor initialization flag, because the offset was read in conjunction with the general execution context. After comparing it with PsInitialSystemProcess in MiChargeFullProcessCommitment, this hypothesis was discarded: it is a pointer to the current process's EPROCESS.

## 2) Range lookup and validation (VAD)

After preparing the packet, the analysis moved to the VAD tree (EPROCESS + 0x560). Inside MiObtainReferencedVadEx, an atomic increment of the node's reference counter is visible. This led to the hypothesis of a smart pointer with a BSOD triggered when the counter reaches zero, while rsp+0x68 was identified as a lock or spinlock status.

VAD (MiLocateAddress):

![MiLocateAddress](screenshots/MiLocateAddress.png)

In MiLocateAddress, the shr r8, 0xc shift discards the page offset and converts the address into a VPN. After that, the following fields are reconstructed from the node in r15: 40-bit StartingVpn (+0x18/+0x20), EndingVpn (+0x1c/+0x21), CommitCharge (+0x34/+0x22 with a < 0x7fffffffd check), and the protection mask 0x70 at +0x30.

MiVadPureReserve then performs a double dereference of VAD + 0x48 -> +0x00, which makes it logical to distinguish between MEM_COMMIT and an empty MEM_RESERVE reservation.

VAD reservation/checks (MiVadPureReserve):

![MiVadPureReserve](screenshots/MiVadPureReserve.png)

## 3) VM and working set preparation

In MiInitializeProbePacketVm, the comparison against 0xffff800000000000 immediately distinguishes user-mode from kernel-mode.

The transition to the PDE (0xfffff6fb40000000, shr 0x12), extraction of the 36-bit PFN, 0x30 stride through MmPfnDatabase (0xfffffde000000000), construction of the parent PTE, lookup from a 16-byte array or PsInitialSystemProcess (0x10000000001), extraction of the 3-bit (shr rdi, 0x12, mask 0x7) and 10-bit (0x3ff) indices lead to a write into (rbx+0x68).

Regarding working set locking, MiLockProbePacketWorkingSet raises cr8 to 2 (saving the previous value in (rbx+0x4c)), checks (rbx+0x48) & 0xf == 1 and EPROCESS + 0x280, then sets bit 0x10.

MiUnlockProbePacketWorkingSet performs the corresponding lock rollback and restores cr8 from (rbx+0x4c).

Working set (MiLockProbePacketWorkingSet):

![MiLockProbePacketWorkingSet](screenshots/MiLockProbePacketWorkingSet.png)

## 4) Main loop: MiProbeAndLockPacket and MiProbePacketContended

At the beginning of MiProbeAndLockPacket, checks of (rbx+0x48) against 0x40 and 0x20 determine the branching: when 0x40 is set, the address is retrieved from (rbx+0x38); otherwise, the current address is compared against the boundaries (rbx+0x98) and (rbx+0xa0).

The bpl counter is checked against 0x3f and 0x0f, and when bpl == 63 and ebp != 0, MiProbePacketContended is called.

There, if (rcx+0x28) is nonzero, MiPageTableLockIsContended is called (range 0xfffff6fb7dbed000..fff, shr r8, 0x3 with mask 0x1ff, queue at gs:0x20 + 0x9c40).

Initially, I assumed that the comparison between (rbx+0x18) and (rbx+0x20) using jbe was checking whether the lock had changed, because contention checks were present nearby.

I later discarded this hypothesis: checking the state of a lock in multithreaded code requires lock cmpxchg, whereas a regular cmp + jbe on a qword indicates a cursor and the upper boundary of a loop.

A similar correction occurred at the tail of MiProbeAndLockPacket: initially, it appeared that one lock counter was being incremented and another decremented. However, examining the registers showed that the loop writes PFNs into the MDL array at (rbx+0x38) and advances (rbx+0x8) and (rbx+0x18).

Inside the iteration itself, MiLockPageLeafPageTable (14028e08c) is called. If necessary, MiProbeLeafPteAccess, MiFaultInProbeAddress, and MiSetProbePagesAhead are executed, the PFN is written to (rbx+0x88), after which MiProbeLockFrame (14028dff5) is called.

Contention in the loop (MiProbePacketContended):

![MiProbePacketContended](screenshots/MiProbePacketContended.png)

## 5) Page table locking: MiLockPageLeafPageTable and MiFastLockLeafPageTable

In MiLockPageLeafPageTable, traversing the 4 levels (var_48..var_30) using the 0x7ffffffff8 mask and the 0xfffff68000000000 base explained the comparison between (rsi+0x28) and the calculated address.

Initially, comparing two fields from the same context seemed strange, but when they match, we already hold the required lock and skip acquiring it again.

If they differ, MiUnlockPageTable is called and the flag at (rsi+0x48) is cleared.

For the range 0xfffff6fb7dbed000..0xfffff6fb7dbed7f8, Present, Accessed, Dirty, and Write are checked, while the shadow/KPTI bit 0x20 from EPROCESS + 0x508 is transferred into the working PTE.

In MiFastLockLeafPageTable, the boundaries 0xfffff68000000000..0xfffff6ffffffffffff lead to KeBugCheckEx (0x1380). The tag (rcx+0xb8) is interpreted based on the values 7, 1, 5, and 3, while the fast path uses a flat array resembling some kind of state table.

The key architectural optimization here is aggressive bit packing without allocating separate lock structures for each page table: through a series of shifts and masks, a 64-bit address is compressed into a compact 2-byte representation combining the address index within the table and the lock status.

During the analysis, the multiplication-by-5 arithmetic initially led to a hypothesis of a 5-bit status field within these two bytes. However, after a more precise analysis of the shifts and masks, it became clear that exactly a 2-bit slot is allocated for the entry state.

This makes it possible to check and modify the lock status atomically in a single instruction within the L1 cache, and the function itself was successfully resolved based on its return code contract of 0 and 2.

Page tables (MiFastLockLeafPageTable):

![MiFastLockLeafPageTable](screenshots/MiFastLockLeafPageTable.png)

## 6) Frame commitment: MiProbeLockFrame

Initially, I estimated the MmPfnDatabase stride as 4 * 16 = 64 and interpreted 0x10000000000 as a check for a terabyte-sized range, while 0x3fffffffffffffff was assumed to clear the lower bits.

The interpretation was corrected by examining the instructions: the base 0xffffde0000000000 is indexed with a stride of 0x30 (48 bytes), and the constants function as bit masks and flags.

Acquiring bit 63 (rbx+0x18) is performed using lock bts qword (rbx+0x18), 0x3f. Under contention, a spin loop involving HvlLongSpinCountMask and HvlEnlightenments is activated.

The following checks are then performed: (rbx+0x22) & 7, the 0x7fff threshold at (rbx+0x20), bit 0x35, whether the partition matches MiSystemPartition, and the counter (rdx+0x8b9c).

On the successful path, the hold counter in the lower 16 bits of (rbx+0x20) is incremented, after which bit 63 is cleared using lock and qword (rbx+0x18), 0x7fffffffffffffff.

The 0x14028e720 branch releases the acquisition, increments data_140e2fb0c, and returns 0xc0000005.

Frame commitment (MiProbeLockFrame):

![MiProbeLockFrame](screenshots/MiProbeLockFrame.png)

## 7) Completion and cleanup in MmProbeAndLockPages

After returning from MiProbeAndLockPacket (14028d94e), the queued spinlock is released (KxReleaseQueuedSpinLock), bits in data_140e2eaac are cleared, and the working set is released (MiUnlockWorkingSetShared).

If MmTrackLockedPages is enabled, MiAddMdlTracker is called. During rollback operations, MmUnlockPages or MmUnlockPhysicalPagesByVa are triggered, with MmTrackLockedPages_2 + 0x290 being modified.

Finally, the commit is returned (MiReturnFullProcessCommitment), the VAD is released (MiUnlockAndDereferenceVad), and based on edi, either RtlRaiseStatus or the epilogue with retn is selected.

Lock release (MiUnlockWorkingSetSharedInProbeAndLock):

![MiUnlockWorkingSetSharedInProbeAndLock](screenshots/MiUnlockWorkingSetSharedInProbeAndLock.png)

## 8) Unresolved areas

The logic of the side block 0x14028e796 inside MiProbeLockFrame after failures involving MiSystemPartition or (rdx+0x8b9c) has not been fully resolved.

The exact MmTrackLockedPages branching on the successful path at the end of MmProbeAndLockPages has not been established.

Finalization/tracking (MiProbeLockEnd):

![MiProbeLockEnd](screenshots/MiProbeLockEnd.png)

---

# MmMapLockedPagesSpecifyCache

Initially, it appeared that in MiFillSystemPtes we were dividing the PFN by 32 and checking flags/status. However, the actual operations involve shr ecx, 0x10, masks 0xc0/0x80, and owner checks (gs:0x188).

The idea involving table indices and overwriting the PFN itself was also discarded: mutations of bytes on the stack do not break the main path, and the loop constructs a PTE using a 0x30 stride and writes it into a PTE slot (mov qword [r12], rbx, stride +0x8).

On the happy path, after MiFillSystemPtes, the js branch leads to rollback/BSOD (MiReleasePtes, MiIssueNoPtesBugcheck), while test r8b, 0x1 / je 0x1402bec96 leads to post-processing and an optional MiInsertPteTracker call.

We do not return the raw reservation result, but rather a system VA within the window, taking the offset within the page into account.

PTE mapping (MmMapLockedPagesSpecifyCache):

![MmMapLockedPagesSpecifyCache](screenshots/MmMapLockedPagesSpecifyCache.png)

---

# IoAllocateMdl

The first argument (rcx -> rbp, r14d) is the buffer address.

This is evident from the fact that the 0xfffffffffffff000 mask is applied to it (clears the lower 12 offset bits -> obtains the clean base address of the page, which is written to MDL + 0x20), while the 0xfff mask (keeps only the lower 12 offset bits -> written to MDL + 0x2c) is also applied.

The second argument is the buffer size in bytes (edx -> esi, written to MDL + 0x28). This is evident from the fact that a 32-bit dword is placed directly into the MDL structure.

MDL structure (rbx):

+0x00 = pointer to the next MDL (zeroed before initialization)

+0x08 = size of the MDL structure itself (calculated from the number of pages + 6 header words, shifted left by 3, and written as a word)

+0x0a = MDL flags (word)

+0x0c = core number (a dword is taken from gs:0x1a4 and written as a word to +0x0c if allocated directly through ExAllocatePool2, or the previous value is taken from [rbx] if retrieved from the cache)

+0x20 = base page address without offset (identified through the 0xfffffffffffff000 mask)

+0x28 = buffer size (esi is stored here)

+0x2c = offset within the page (identified through the 0xfff mask)

GS:0x20 -> current processor structure (this is evident from the fact that we use it to access the local memory lists of the current processor and check the state of the processor itself).

GS:0x20 -> +0x830 - local LookAsideList, 0x838 - Global (this is evident from the fact that we retrieve a pointer from gs:0x20, validate the first address, and pass it to ExpInterlockedPopEntrySList).

GS:0x1a4 -> current core number.

0x830 -> +0x24 = Tag, +0x28 = Size, +0x2c = PoolType, +0x30 = Allocate function address (this is evident from how arguments are loaded into ecx, r8d, and edx from these fields before calling [r15+0x30]).

ExpInterlockedPopEntrySList, 1st argument + 0x8 first address (this is evident from the fact that we retrieve the first address from the target object, clear its lower 4 bits, and obtain the clean address).

The third argument is a flag (passed into the MDL flags).

The fourth argument is an optional pointer to a structure in the helper (this is evident from the fact that it is read as a 64-bit qword, checked using test rax, rax, and if it is not 0, execution branches to attach the MDL to it).

ViApiInitialized + 0x8 = verifier initialization flag (together with KernelVerifier, determines whether we can retrieve an MDL from the cache or must allocate it directly).

## IoAllocateMdl

We check the size. If it is less than 184, we check whether ViApiInitialized is initialized. If not, we check whether KernelVerifier is enabled. If it is, we check the local LookAside lists using the ExpInterlockedPopEntrySList function, which checks the first address from our target object, and if it is not zero, we atomically return this list. If the local list is empty, we do the same with the global list (+0x838).

This is indicated by the fact that we retrieve this from the system register gs using the offset, increment the access counter, and call a function that retrieves the first address from the target object, clears the lower 4 bits, and obtains the clean address. If it is equal to 0, we return NULL; otherwise, we return it.

If zero is returned, we increment the miss counter, pass the return status into a local variable, and place r15+0x30 into rax.

r15 = LookAside

edx = [r15 + 0x2c] (pool type)

r8d = [r15 + 0x28] (size)

ecx = [r15 + 0x24] (tag)

And we call the allocation function from rax.

If the size is too large or the verifier prevents cache usage, we proceed with direct allocation: we check the DPC activity byte of the current core (in the structure from gs:0x20). If it is equal to 0, we allocate memory through ExAllocatePool2 using the tag 0x206c644d ('Mdl '), write the core number from gs:0x1a4 into +0x0c, and initialize the MDL fields.

IoAllocateMdl:

Check size -> less than 184 -> check ViApiInitialized -> check KernelVerifier -> check local LookAside lists -> if empty, check global lists -> if global lists are empty, allocate through callback [r15+0x30] -> if size is large or verifier is enabled, check the current core's DPC byte, if equal to 0 -> allocate memory through ExAllocatePool2 -> initialize MDL fields -> if the 4th argument is not 0, attach it.

![IoAllocateMdl](screenshots/IoAllocateMdl.png)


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

