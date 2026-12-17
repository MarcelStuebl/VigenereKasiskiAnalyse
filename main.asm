; Kasiski-Analyse: bestimmt die wahrscheinliche Passwortlaenge eines
; Vigenere-Geheimtextes, danach per Haeufigkeitsanalyse das Passwort. Win32, NASM, C-Laufzeitbibliothek.
;
; Bauen:  nasm -f win32 main.asm -o main.obj
;         gcc -m32 main.obj -o main.exe

global _main
extern _printf, _scanf, _fopen, _fread, _fclose, _fprintf, _strcmp
extern _ExitProcess@4, _getch

MAX_TEXT    equ 20000       ; maximale Anzahl Buchstaben
MIN_LEN     equ 3           ; kuerzeste gesuchte Parallelstelle
MAX_KEY     equ 20          ; groesste gepruefte Passwortlaenge

section .data
    fmt_name     db " %259[^", 10, "]", 0
    mode_read    db "rb", 0
    mode_write   db "w", 0

    msg_in       db "Name der Eingabedatei (Geheimtext): ", 0
    msg_out      db "Name der Ausgabedatei: ", 0
    msg_same     db "Ein- und Ausgabedatei muessen verschieden sein!", 10, 0
    msg_err_in   db "Eingabedatei konnte nicht geoeffnet werden!", 10, 0
    msg_err_out  db "Ausgabedatei konnte nicht erstellt werden!", 10, 0
    msg_done     db "Fertig. Das Protokoll steht in: %s", 10, 0
    msg_exit     db "Zum Beenden beliebige Taste druecken", 10, 0

    log_title    db "=== KASISKI-ANALYSE ===", 10, "Eingabedatei: %s", 10, 10, 0
    log_step1    db "--- Schritt 1: Text bereinigen (nur A-Z, Grossbuchstaben) ---", 10
                 db "Anzahl Buchstaben: %d", 10, 0
    log_cut      db "WARNUNG: Datei zu gross, nur der Anfang wurde untersucht.", 10, 0
    log_line     db "%.*s", 10, 0
    log_step2    db 10, "--- Schritt 2: Parallelstellen suchen (ab 3 Zeichen) ---", 10, 0
    log_repeat   db "%4d) %.*s (Laenge %d): Position %d und %d, Abstand %d, Teiler:", 0
    log_number   db " %d", 0
    log_newline  db 10, 0
    log_count    db "Gefundene Parallelstellen: %d", 10, 0
    log_step3    db 10, "--- Schritt 3: Teiler der Abstaende auswerten ---", 10
                 db "Gewicht: Laenge 3 zaehlt 1, Laenge 4 zaehlt 2, usw.", 10
                 db "Bewertung: Gewicht*Teiler/Gesamtgewicht (100 = reiner Zufall)", 10, 10
                 db "Teiler  Anzahl  Gewicht  Bewertung", 10, 0
    log_row      db "%6d  %6d  %7d  %9d", 10, 0
    log_ggt      db 10, "ggT aller Abstaende ab Laenge 4: %d (0 = keine vorhanden)", 10, 0
    log_result   db 10, "=== ERGEBNIS ===", 10, "Wahrscheinliche Passwortlaenge: %d", 10, 0
    log_unsure   db "Achtung: kaum besser als Zufall, Ergebnis unsicher.", 10, 0
    log_none     db 10, "=== ERGEBNIS ===", 10
                 db "Zu wenige Parallelstellen, keine Passwortlaenge bestimmbar.", 10, 0

    log_step4    db 10, "--- Schritt 4: Haeufigkeitsanalyse je Spalte ---", 10
                 db "Jede Spalte ist eine Caesar-Verschiebung. Alle 26 Verschiebungen", 10
                 db "werden mit den deutschen Buchstabenhaeufigkeiten verglichen.", 10, 10, 0
    log_column   db "Spalte %2d: %5d Buchstaben, haeufigster %c (%d mal) -> %c "
                 db "(Bewertung %d, zweitbeste Wahl %c mit %d)", 10, 0
    log_shorter  db "Das Passwort wiederholt sich, gekuerzt auf Laenge %d.", 10, 0
    log_key      db 10, "Gefundenes Passwort: %s", 10, 0
    log_step5    db 10, "--- Schritt 5: Entschluesselter Text ---", 10, 0

    ; Haeufigkeit A-Z in deutschen Texten (in Hundertstel Prozent)
    freq         dd 651, 189, 306, 508, 1740, 166, 301, 476, 755, 27, 121, 344, 253
                 dd 978, 251, 79, 2, 700, 727, 615, 435, 67, 189, 3, 4, 113

section .bss
    name_in   resb 260
    name_out  resb 260
    file_in   resd 1
    file_out  resd 1
    raw       resb 4096             ; Lesepuffer
    text      resb MAX_TEXT         ; bereinigter Text
    n         resd 1                ; Anzahl Buchstaben
    cut       resd 1                ; 1 = Text wurde abgeschnitten
    repeats   resd 1                ; Anzahl Parallelstellen
    total     resd 1                ; Summe aller Gewichte
    ggt       resd 1
    dist      resd 1
    rlen      resd 1
    anzahl    resd MAX_KEY + 1
    gewicht   resd MAX_KEY + 1
    score     resd MAX_KEY + 1
    klen      resd 1                ; Passwortlaenge
    column    resd 1                ; aktuelle Spalte
    colsize   resd 1                ; Buchstaben in der Spalte
    counts    resd 26               ; Haeufigkeiten der Spalte
    best      resd 1                ; beste Bewertung
    bestshift resd 1
    second    resd 1                ; zweitbeste Bewertung
    secshift  resd 1
    key       resb MAX_KEY + 1

section .text
_main:
    ;--- Dateinamen abfragen ---
    push msg_in
    call _printf
    add esp, 4
    push name_in
    push fmt_name
    call _scanf
    add esp, 8

    push msg_out
    call _printf
    add esp, 4
    push name_out
    push fmt_name
    call _scanf
    add esp, 8

    push name_out
    push name_in
    call _strcmp
    add esp, 8
    test eax, eax
    jnz open_input
    push msg_same
    jmp error_exit

open_input:
    push mode_read
    push name_in
    call _fopen
    add esp, 8
    test eax, eax
    jnz input_ok
    push msg_err_in
    jmp error_exit
input_ok:
    mov [file_in], eax

;--- Datei blockweise lesen und bereinigen ---
    xor edi, edi                    ; edi = Anzahl Buchstaben
read_block:
    push dword [file_in]
    push 4096
    push 1
    push raw
    call _fread
    add esp, 16
    test eax, eax                   ; 0 Bytes = Dateiende
    jz read_done

    mov ecx, eax                    ; Anzahl gelesener Bytes
    mov esi, raw
filter_loop:
    mov al, [esi]
    inc esi
    and al, 0DFh                    ; a-z -> A-Z
    cmp al, 'A'
    jb filter_next
    cmp al, 'Z'
    ja filter_next
    cmp edi, MAX_TEXT
    jae filter_full
    mov [text + edi], al
    inc edi
filter_next:
    dec ecx
    jnz filter_loop
    jmp read_block
filter_full:
    mov dword [cut], 1

read_done:
    mov [n], edi
    push dword [file_in]
    call _fclose
    add esp, 4

    push mode_write
    push name_out
    call _fopen
    add esp, 8
    test eax, eax
    jnz output_ok
    push msg_err_out
    jmp error_exit
output_ok:
    mov [file_out], eax

;--- Protokoll: Schritt 1 ---
    push name_in
    push log_title
    push dword [file_out]
    call _fprintf
    add esp, 12

    push dword [n]
    push log_step1
    push dword [file_out]
    call _fprintf
    add esp, 12

    cmp dword [cut], 0
    je print_text
    push log_cut
    push dword [file_out]
    call _fprintf
    add esp, 8

print_text:
    xor esi, esi
text_loop:                          ; 60 Zeichen pro Zeile
    mov eax, [n]
    sub eax, esi
    jle step2
    cmp eax, 60
    jle text_print
    mov eax, 60
text_print:
    lea edx, [text + esi]
    push edx
    push eax
    push log_line
    push dword [file_out]
    call _fprintf
    add esp, 16
    add esi, 60
    jmp text_loop

;--- Schritt 2: Parallelstellen suchen ---
step2:
    push log_step2
    push dword [file_out]
    call _fprintf
    add esp, 8

    xor esi, esi                    ; esi = erste Position
outer_loop:
    mov eax, esi
    add eax, MIN_LEN
    cmp eax, [n]
    jge search_done
    lea edi, [esi + 1]              ; edi = zweite Position
inner_loop:
    mov eax, edi
    add eax, MIN_LEN
    cmp eax, [n]
    jg outer_next

    ; Ist das Zeichen davor auch gleich, wurde die Stelle schon gezaehlt
    test esi, esi
    jz compare
    mov al, [text + esi - 1]
    cmp al, [text + edi - 1]
    je inner_next

compare:
    xor ecx, ecx                    ; ecx = Laenge der Uebereinstimmung
compare_loop:
    lea eax, [edi + ecx]
    cmp eax, [n]
    jge compare_done
    mov al, [text + esi + ecx]
    cmp al, [text + edi + ecx]
    jne compare_done
    inc ecx
    jmp compare_loop
compare_done:
    cmp ecx, MIN_LEN
    jl inner_next

    mov [rlen], ecx
    mov eax, edi
    sub eax, esi
    mov [dist], eax
    inc dword [repeats]

    push eax                        ; Abstand
    lea edx, [edi + 1]
    push edx                        ; Position 2 (ab 1 gezaehlt)
    lea edx, [esi + 1]
    push edx                        ; Position 1
    push ecx                        ; Laenge
    lea edx, [text + esi]
    push edx                        ; Zeichenfolge
    push ecx                        ; Anzahl Zeichen fuer %.*s
    push dword [repeats]
    push log_repeat
    push dword [file_out]
    call _fprintf
    add esp, 36

    ; ggT nur aus laengeren (verlaesslicheren) Stellen
    cmp dword [rlen], 4
    jl divisors
    mov eax, [ggt]
    mov ecx, [dist]
euklid:
    test ecx, ecx
    jz euklid_done
    xor edx, edx
    div ecx
    mov eax, ecx
    mov ecx, edx
    jmp euklid
euklid_done:
    mov [ggt], eax

divisors:
    mov eax, [rlen]
    sub eax, 2                      ; Gewicht = Laenge - 2
    add [total], eax

    mov ebx, 2                      ; ebx = moeglicher Teiler
divisor_loop:
    mov eax, [dist]
    xor edx, edx
    div ebx
    test edx, edx
    jnz divisor_next
    inc dword [anzahl + ebx*4]
    mov eax, [rlen]
    sub eax, 2
    add [gewicht + ebx*4], eax

    push ebx
    push log_number
    push dword [file_out]
    call _fprintf
    add esp, 12
divisor_next:
    inc ebx
    cmp ebx, MAX_KEY
    jle divisor_loop

    push log_newline
    push dword [file_out]
    call _fprintf
    add esp, 8

inner_next:
    inc edi
    jmp inner_loop
outer_next:
    inc esi
    jmp outer_loop

;--- Schritt 3: Auswertung ---
search_done:
    push dword [repeats]
    push log_count
    push dword [file_out]
    call _fprintf
    add esp, 12

    push log_step3
    push dword [file_out]
    call _fprintf
    add esp, 8

    mov ebx, 2
    xor edi, edi                    ; edi = beste Bewertung
score_loop:
    xor eax, eax
    cmp dword [total], 0
    je score_store
    mov eax, [gewicht + ebx*4]
    imul eax, ebx
    mov ecx, 100
    mul ecx                         ; edx:eax = Gewicht*Teiler*100
    div dword [total]
score_store:
    mov [score + ebx*4], eax
    cmp dword [anzahl + ebx*4], 2   ; ein einzelner Treffer zaehlt nicht
    jl score_print
    cmp eax, edi
    jle score_print
    mov edi, eax
score_print:
    push eax
    push dword [gewicht + ebx*4]
    push dword [anzahl + ebx*4]
    push ebx
    push log_row
    push dword [file_out]
    call _fprintf
    add esp, 24
    inc ebx
    cmp ebx, MAX_KEY
    jle score_loop

    push dword [ggt]
    push log_ggt
    push dword [file_out]
    call _fprintf
    add esp, 12

    test edi, edi
    jz no_result

    ; Vielfache der echten Laenge werden aehnlich hoch bewertet, daher:
    ; kleinsten Teiler nehmen, der mindestens 2/3 der Bestnote erreicht
    imul esi, edi, 2                ; esi = 2 * beste Bewertung
    mov ebx, 2
pick_loop:
    cmp dword [anzahl + ebx*4], 2
    jl pick_next
    mov eax, [score + ebx*4]
    imul eax, eax, 3                ; 3 * Bewertung
    cmp eax, esi
    jge pick_done
pick_next:
    inc ebx
    jmp pick_loop
pick_done:
    push ebx
    push log_result
    push dword [file_out]
    call _fprintf
    add esp, 12

    push ebx                        ; Ergebnis auch am Bildschirm
    push log_result
    call _printf
    add esp, 8

    cmp edi, 130
    jge crack
    push log_unsure
    push dword [file_out]
    call _fprintf
    add esp, 8
    push log_unsure
    call _printf
    add esp, 4

;--- Schritt 4: Passwort bestimmen (ebx = Passwortlaenge) ---
crack:
    mov [klen], ebx
    push log_step4
    push dword [file_out]
    call _fprintf
    add esp, 8

    mov dword [column], 0
column_loop:
    xor eax, eax                    ; Zaehler loeschen
    mov edi, counts
    mov ecx, 26
    rep stosd

    ; jeden klen-ten Buchstaben ab der Spalte zaehlen
    mov dword [colsize], 0
    mov esi, [column]
count_loop:
    cmp esi, [n]
    jge count_done
    movzx eax, byte [text + esi]
    inc dword [counts + (eax - 'A')*4]
    inc dword [colsize]
    add esi, [klen]
    jmp count_loop
count_done:
    mov dword [best], -1
    mov dword [second], -1
    xor edi, edi                    ; edi = Verschiebung 0..25
shift_loop:
    xor esi, esi                    ; esi = Bewertung
    xor ecx, ecx                    ; ecx = Geheimtextbuchstabe
letter_loop:
    mov eax, ecx                    ; Klartext = (Geheim - Verschiebung) mod 26
    sub eax, edi
    jns letter_ok
    add eax, 26
letter_ok:
    mov eax, [freq + eax*4]
    imul eax, [counts + ecx*4]
    add esi, eax
    inc ecx
    cmp ecx, 26
    jl letter_loop

    cmp esi, [best]
    jle not_best
    mov eax, [best]                 ; bisher Beste wird Zweite
    mov [second], eax
    mov eax, [bestshift]
    mov [secshift], eax
    mov [best], esi
    mov [bestshift], edi
    jmp shift_next
not_best:
    cmp esi, [second]
    jle shift_next
    mov [second], esi
    mov [secshift], edi
shift_next:
    inc edi
    cmp edi, 26
    jl shift_loop

    mov ebx, [column]
    mov eax, [bestshift]
    add al, 'A'
    mov [key + ebx], al

    ; haeufigsten Buchstaben fuer das Protokoll suchen
    xor esi, esi                    ; esi = Index des Maximums
    mov ecx, 1
max_loop:
    mov eax, [counts + ecx*4]
    cmp eax, [counts + esi*4]
    jle max_next
    mov esi, ecx
max_next:
    inc ecx
    cmp ecx, 26
    jl max_loop

    ; Bewertungen auf "pro Buchstabe" umrechnen und protokollieren
    mov ecx, [colsize]
    mov eax, [second]
    xor edx, edx
    div ecx
    push eax
    mov eax, [secshift]
    add eax, 'A'
    push eax
    mov eax, [best]
    xor edx, edx
    div ecx
    push eax
    mov eax, [bestshift]
    add eax, 'A'
    push eax
    push dword [counts + esi*4]
    lea eax, [esi + 'A']
    push eax
    push ecx
    lea eax, [ebx + 1]
    push eax
    push log_column
    push dword [file_out]
    call _fprintf
    add esp, 40

    inc dword [column]
    mov eax, [column]
    cmp eax, [klen]
    jl column_loop

    ; Passwort wie SECRETSECRET auf SECRET kuerzen
    mov ecx, 1                      ; ecx = moegliche Periode
period_loop:
    cmp ecx, [klen]
    jge period_done
    mov eax, [klen]
    xor edx, edx
    div ecx
    test edx, edx
    jnz period_next
    mov esi, ecx
period_check:
    mov edi, esi
    sub edi, ecx
    mov al, [key + esi]
    cmp al, [key + edi]
    jne period_next
    inc esi
    cmp esi, [klen]
    jl period_check
    mov [klen], ecx
    push ecx
    push log_shorter
    push dword [file_out]
    call _fprintf
    add esp, 12
    jmp period_done
period_next:
    inc ecx
    jmp period_loop
period_done:
    mov eax, [klen]
    mov byte [key + eax], 0

    push key
    push log_key
    push dword [file_out]
    call _fprintf
    add esp, 12
    push key
    push log_key
    call _printf
    add esp, 8

;--- Schritt 5: entschluesseln ---
    xor esi, esi                    ; Position im Text
    xor edi, edi                    ; Position im Passwort
decrypt_loop:
    cmp esi, [n]
    jge decrypt_done
    mov al, [text + esi]
    sub al, [key + edi]             ; -25 .. 25
    jns decrypt_ok
    add al, 26
decrypt_ok:
    add al, 'A'
    mov [text + esi], al
    inc esi
    inc edi
    cmp edi, [klen]
    jl decrypt_loop
    xor edi, edi
    jmp decrypt_loop
decrypt_done:
    push log_step5
    push dword [file_out]
    call _fprintf
    add esp, 8

    xor esi, esi
plain_loop:                         ; 60 Zeichen pro Zeile
    mov eax, [n]
    sub eax, esi
    jle finish
    cmp eax, 60
    jle plain_print
    mov eax, 60
plain_print:
    lea edx, [text + esi]
    push edx
    push eax
    push log_line
    push dword [file_out]
    call _fprintf
    add esp, 16
    add esi, 60
    jmp plain_loop

no_result:
    push log_none
    push dword [file_out]
    call _fprintf
    add esp, 8
    push log_none
    call _printf
    add esp, 4

finish:
    push dword [file_out]
    call _fclose
    add esp, 4

    push name_out
    push msg_done
    call _printf
    add esp, 8
    xor ebx, ebx                    ; Exit-Code 0
    jmp wait_exit

error_exit:                         ; Meldung liegt schon am Stack
    call _printf
    add esp, 4
    mov ebx, 1

wait_exit:
    push msg_exit
    call _printf
    add esp, 4
    call _getch
    push ebx
    call _ExitProcess@4