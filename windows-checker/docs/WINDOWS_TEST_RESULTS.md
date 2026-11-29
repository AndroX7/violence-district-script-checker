# Hasil uji Windows — 0.2.0-rc.1

> **Status: BELUM DIJALANKAN.** Belum ada satu pun tes Windows yang dijalankan. Semua baris di bawah `NOT_RUN`.
> Isi dengan hasil aktual dari `smoke_results.md` dan `benchmark_summary.md`. Jangan mengubah `NOT_RUN` menjadi
> `PASS` tanpa bukti di folder hasil.

## Lingkungan
| Item | Nilai |
|---|---|
| Tanggal uji | |
| Penguji (peran) | |
| Windows (edisi, versi, build) | |
| CPU / logical processors / RAM | |
| Antivirus aktif | |
| Sysmon (versi, config) | |
| Desktop dialihkan ke OneDrive? | |
| Versi Roblox (`version-…`) | |
| Overlay yang aktif (Discord/Steam/NVIDIA/RTSS/OBS) | |

## Smoke test
| Id | Skenario | User biasa | Administrator | Catatan / bug |
|---|---|---|---|---|
| S01 | Lingkungan | NOT_RUN | NOT_RUN | |
| S02 | Basic, Roblox belum dibuka | NOT_RUN | NOT_RUN | |
| S03 | Roblox dibuka lalu ditutup | NOT_RUN | NOT_RUN | |
| S04 | Roblox sudah berjalan | NOT_RUN | NOT_RUN | |
| S05 | Event file nyata (folder uji) | NOT_RUN | NOT_RUN | |
| S06 | Enhanced tanpa Sysmon | NOT_RUN | NOT_RUN | |
| S07 | Enhanced dengan Sysmon | — | NOT_RUN | |
| S08 | Desktop / OneDrive | NOT_RUN | NOT_RUN | |
| S09 | Kegagalan logging + batas laporan | NOT_RUN | NOT_RUN | |
| S10 | Ctrl+C + pelepasan resource | NOT_RUN | NOT_RUN | |
| S11 | Tombol X | NOT_RUN | NOT_RUN | |
| S12 | Tidak ada sisa service/task/Run/proses | NOT_RUN | NOT_RUN | |
| S13 | Simulasi di Windows | NOT_RUN | NOT_RUN | |

## Pemeriksaan yang ditolak Windows (salin apa adanya)
| Pemeriksaan | API | Win32 / HRESULT | Hak (user/admin) | Roblox berjalan? |
|---|---|---|---|---|
| module_enumeration | | | | |
| memory_map (Advanced) | | | | |
| log Sysmon | | | | |
| log Security 4688 | | | | |

## Benchmark (≥ 30 menit, Roblox berjalan)
| Mode | Proses | Fase | CPU % rata-rata / puncak | Private MiB rata-rata / puncak | Working set MiB rata-rata / puncak |
|---|---|---|---|---|---|
| basic | checker | steady | NOT_RUN | | |
| enhanced | checker | steady | NOT_RUN | | |
| enhanced | Sysmon64 | steady | NOT_RUN | | |
| enhanced | svchost EventLog | steady | NOT_RUN | | |

| Mode | Antrean rata-rata / puncak | Event terlewat | Enrichment dilewati | Pertumbuhan laporan (byte/menit) | Ukuran akhir |
|---|---|---|---|---|---|
| basic | NOT_RUN | | | | |
| enhanced | NOT_RUN | | | | |

## Temuan REVIEW/HIGH tanpa cheat (data false positive)
| EventId | EventType | Proses pelaku | Penjelasan yang mungkin |
|---|---|---|---|

## Bug yang ditemukan saat uji Windows
| # | Langkah | Yang diharapkan | Yang terjadi | Bukti (file/baris) |
|---|---|---|---|---|
