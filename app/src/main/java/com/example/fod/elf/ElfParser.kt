package com.example.fod.elf

import java.nio.ByteBuffer
import java.nio.ByteOrder

data class ElfParseResult(
    val valid: Boolean,
    val elfClass: String?,
    val machine: String?,
    val soname: String?,
    val runpath: String?,
    val dtNeeded: List<String>,
    val error: String?,
    val dynamicSymbols: List<String> = emptyList(),
)

/**
 * Pure-Kotlin ELF32/ELF64 parser extracting DT_NEEDED, DT_SONAME, and DT_RUNPATH
 * without requiring device-side readelf or ldd binaries.
 */
object ElfParser {

    private const val EI_CLASS = 4
    private const val EI_DATA = 5
    private const val ELFCLASS32 = 1
    private const val ELFCLASS64 = 2
    private const val ELFDATA2LSB = 1
    private const val ELFDATA2MSB = 2

    private const val PT_LOAD = 1L
    private const val PT_DYNAMIC = 2L

    private const val SHT_STRTAB = 3L
    private const val SHT_DYNAMIC = 6L
    private const val SHT_DYNSYM = 11L

    private const val DT_NULL = 0L
    private const val DT_NEEDED = 1L
    private const val DT_STRTAB = 5L
    private const val DT_SONAME = 14L
    private const val DT_RPATH = 15L
    private const val DT_RUNPATH = 29L

    fun parse(bytes: ByteArray): ElfParseResult {
        if (bytes.size < 52) {
            return ElfParseResult(false, null, null, null, null, emptyList(), "Fichier trop petit (${bytes.size} o)")
        }
        if (bytes[0] != 0x7F.toByte() || bytes[1] != 'E'.code.toByte() ||
            bytes[2] != 'L'.code.toByte() || bytes[3] != 'F'.code.toByte()
        ) {
            return ElfParseResult(false, null, null, null, null, emptyList(), "En-tête magique ELF absent")
        }

        val elfClassCode = bytes[EI_CLASS].toInt() and 0xFF
        val elfDataCode = bytes[EI_DATA].toInt() and 0xFF
        val order = when (elfDataCode) {
            ELFDATA2LSB -> ByteOrder.LITTLE_ENDIAN
            ELFDATA2MSB -> ByteOrder.BIG_ENDIAN
            else -> return ElfParseResult(false, null, null, null, null, emptyList(), "Endianness ELF inconnue: $elfDataCode")
        }

        val is64 = when (elfClassCode) {
            ELFCLASS32 -> false
            ELFCLASS64 -> true
            else -> return ElfParseResult(false, null, null, null, null, emptyList(), "Classe ELF inconnue: $elfClassCode")
        }
        val elfClassName = if (is64) "ELF64" else "ELF32"

        if (is64 && bytes.size < 64) {
            return ElfParseResult(false, elfClassName, null, null, null, emptyList(), "En-tête ELF64 tronqué")
        }

        val buf = ByteBuffer.wrap(bytes).order(order)
        val eMachine = buf.getShort(18).toInt() and 0xFFFF
        val machineName = when (eMachine) {
            3 -> "x86"
            40 -> "ARM (32-bit)"
            62 -> "x86_64"
            183 -> "AArch64"
            243 -> "RISC-V"
            else -> "Machine($eMachine)"
        }

        return try {
            val dynamicInfo = if (is64) parse64(buf, bytes) else parse32(buf, bytes)
            ElfParseResult(
                valid = true,
                elfClass = elfClassName,
                machine = machineName,
                soname = dynamicInfo.soname,
                runpath = dynamicInfo.runpath,
                dtNeeded = dynamicInfo.needed,
                error = null,
                dynamicSymbols = dynamicInfo.symbols,
            )
        } catch (t: Throwable) {
            ElfParseResult(
                valid = false,
                elfClass = elfClassName,
                machine = machineName,
                soname = null,
                runpath = null,
                dtNeeded = emptyList(),
                error = t.message ?: t.javaClass.simpleName,
                dynamicSymbols = emptyList(),
            )
        }
    }

    private data class DynamicParsed(
        val needed: List<String>,
        val soname: String?,
        val runpath: String?,
        val symbols: List<String> = emptyList(),
    )

    private data class LoadSegment(
        val offset: Long,
        val vaddr: Long,
        val filesz: Long,
    )

    private fun parse64(buf: ByteBuffer, bytes: ByteArray): DynamicParsed {
        val ePhoff = buf.getLong(32)
        val eShoff = buf.getLong(40)
        val ePhentsize = buf.getShort(54).toInt() and 0xFFFF
        val ePhnum = buf.getShort(56).toInt() and 0xFFFF
        val eShentsize = buf.getShort(58).toInt() and 0xFFFF
        val eShnum = buf.getShort(60).toInt() and 0xFFFF

        // Strategy 1: Section headers (SHT_DYNAMIC + SHT_DYNSYM -> linked SHT_STRTAB)
        if (eShoff > 0 && eShnum > 0 && eShentsize >= 64) {
            var dynamicResult: DynamicParsed? = null
            val dynsymList = mutableListOf<String>()
            for (i in 0 until eShnum) {
                val shOff = (eShoff + i.toLong() * eShentsize).toInt()
                if (shOff < 0 || shOff + 64 > bytes.size) break
                val shType = buf.getInt(shOff + 4).toLong() and 0xFFFFFFFFL
                if (shType == SHT_DYNAMIC && dynamicResult == null) {
                    val dynOffset = buf.getLong(shOff + 24)
                    val dynSize = buf.getLong(shOff + 32)
                    val shLink = buf.getInt(shOff + 40)
                    if (shLink in 0 until eShnum) {
                        val strShOff = (eShoff + shLink.toLong() * eShentsize).toInt()
                        if (strShOff >= 0 && strShOff + 64 <= bytes.size) {
                            val strType = buf.getInt(strShOff + 4).toLong() and 0xFFFFFFFFL
                            if (strType == SHT_STRTAB) {
                                val strOff = buf.getLong(strShOff + 24)
                                val strSize = buf.getLong(strShOff + 32)
                                dynamicResult = readDynamicEntries64(buf, bytes, dynOffset, dynSize, strOff, strSize)
                            }
                        }
                    }
                } else if (shType == SHT_DYNSYM) {
                    val symOffset = buf.getLong(shOff + 24)
                    val symSize = buf.getLong(shOff + 32)
                    val shLink = buf.getInt(shOff + 40)
                    if (shLink in 0 until eShnum) {
                        val strShOff = (eShoff + shLink.toLong() * eShentsize).toInt()
                        if (strShOff >= 0 && strShOff + 64 <= bytes.size) {
                            val strType = buf.getInt(strShOff + 4).toLong() and 0xFFFFFFFFL
                            if (strType == SHT_STRTAB) {
                                val strOff = buf.getLong(strShOff + 24)
                                val strSize = buf.getLong(strShOff + 32)
                                dynsymList.addAll(readDynSym64(buf, bytes, symOffset, symSize, strOff, strSize))
                            }
                        }
                    }
                }
            }
            if (dynamicResult != null) {
                return dynamicResult.copy(symbols = dynsymList.distinct().take(120))
            }
        }

        // Strategy 2: Program headers fallback (for stripped section headers)
        if (ePhoff > 0 && ePhnum > 0 && ePhentsize >= 56) {
            val loads = mutableListOf<LoadSegment>()
            var dynFileOffset = -1L
            var dynFileSize = 0L
            for (i in 0 until ePhnum) {
                val phOff = (ePhoff + i.toLong() * ePhentsize).toInt()
                if (phOff < 0 || phOff + 56 > bytes.size) break
                val pType = buf.getInt(phOff).toLong() and 0xFFFFFFFFL
                val pOffset = buf.getLong(phOff + 8)
                val pVaddr = buf.getLong(phOff + 16)
                val pFilesz = buf.getLong(phOff + 32)
                if (pType == PT_LOAD) {
                    loads.add(LoadSegment(pOffset, pVaddr, pFilesz))
                } else if (pType == PT_DYNAMIC) {
                    dynFileOffset = pOffset
                    dynFileSize = pFilesz
                }
            }
            if (dynFileOffset >= 0 && dynFileSize > 0) {
                val strVaddr = findDynamicTag64(buf, bytes, dynFileOffset, dynFileSize, DT_STRTAB)
                if (strVaddr != null) {
                    val strFileOffset = vaddrToOffset(loads, strVaddr)
                    if (strFileOffset != null) {
                        val maxLen = (bytes.size - strFileOffset).coerceAtLeast(0L)
                        return readDynamicEntries64(buf, bytes, dynFileOffset, dynFileSize, strFileOffset, maxLen)
                    }
                }
            }
        }
        return DynamicParsed(emptyList(), null, null)
    }

    private fun parse32(buf: ByteBuffer, bytes: ByteArray): DynamicParsed {
        val ePhoff = buf.getInt(28).toLong() and 0xFFFFFFFFL
        val eShoff = buf.getInt(32).toLong() and 0xFFFFFFFFL
        val ePhentsize = buf.getShort(42).toInt() and 0xFFFF
        val ePhnum = buf.getShort(44).toInt() and 0xFFFF
        val eShentsize = buf.getShort(46).toInt() and 0xFFFF
        val eShnum = buf.getShort(48).toInt() and 0xFFFF

        if (eShoff > 0 && eShnum > 0 && eShentsize >= 40) {
            var dynamicResult: DynamicParsed? = null
            val dynsymList = mutableListOf<String>()
            for (i in 0 until eShnum) {
                val shOff = (eShoff + i.toLong() * eShentsize).toInt()
                if (shOff < 0 || shOff + 40 > bytes.size) break
                val shType = buf.getInt(shOff + 4).toLong() and 0xFFFFFFFFL
                if (shType == SHT_DYNAMIC && dynamicResult == null) {
                    val dynOffset = buf.getInt(shOff + 16).toLong() and 0xFFFFFFFFL
                    val dynSize = buf.getInt(shOff + 20).toLong() and 0xFFFFFFFFL
                    val shLink = buf.getInt(shOff + 24)
                    if (shLink in 0 until eShnum) {
                        val strShOff = (eShoff + shLink.toLong() * eShentsize).toInt()
                        if (strShOff >= 0 && strShOff + 40 <= bytes.size) {
                            val strType = buf.getInt(strShOff + 4).toLong() and 0xFFFFFFFFL
                            if (strType == SHT_STRTAB) {
                                val strOff = buf.getInt(strShOff + 16).toLong() and 0xFFFFFFFFL
                                val strSize = buf.getInt(strShOff + 20).toLong() and 0xFFFFFFFFL
                                dynamicResult = readDynamicEntries32(buf, bytes, dynOffset, dynSize, strOff, strSize)
                            }
                        }
                    }
                } else if (shType == SHT_DYNSYM) {
                    val symOffset = buf.getInt(shOff + 16).toLong() and 0xFFFFFFFFL
                    val symSize = buf.getInt(shOff + 20).toLong() and 0xFFFFFFFFL
                    val shLink = buf.getInt(shOff + 24)
                    if (shLink in 0 until eShnum) {
                        val strShOff = (eShoff + shLink.toLong() * eShentsize).toInt()
                        if (strShOff >= 0 && strShOff + 40 <= bytes.size) {
                            val strType = buf.getInt(strShOff + 4).toLong() and 0xFFFFFFFFL
                            if (strType == SHT_STRTAB) {
                                val strOff = buf.getInt(strShOff + 16).toLong() and 0xFFFFFFFFL
                                val strSize = buf.getInt(strShOff + 20).toLong() and 0xFFFFFFFFL
                                dynsymList.addAll(readDynSym32(buf, bytes, symOffset, symSize, strOff, strSize))
                            }
                        }
                    }
                }
            }
            if (dynamicResult != null) {
                return dynamicResult.copy(symbols = dynsymList.distinct().take(120))
            }
        }

        if (ePhoff > 0 && ePhnum > 0 && ePhentsize >= 32) {
            val loads = mutableListOf<LoadSegment>()
            var dynFileOffset = -1L
            var dynFileSize = 0L
            for (i in 0 until ePhnum) {
                val phOff = (ePhoff + i.toLong() * ePhentsize).toInt()
                if (phOff < 0 || phOff + 32 > bytes.size) break
                val pType = buf.getInt(phOff).toLong() and 0xFFFFFFFFL
                val pOffset = buf.getInt(phOff + 4).toLong() and 0xFFFFFFFFL
                val pVaddr = buf.getInt(phOff + 8).toLong() and 0xFFFFFFFFL
                val pFilesz = buf.getInt(phOff + 16).toLong() and 0xFFFFFFFFL
                if (pType == PT_LOAD) {
                    loads.add(LoadSegment(pOffset, pVaddr, pFilesz))
                } else if (pType == PT_DYNAMIC) {
                    dynFileOffset = pOffset
                    dynFileSize = pFilesz
                }
            }
            if (dynFileOffset >= 0 && dynFileSize > 0) {
                val strVaddr = findDynamicTag32(buf, bytes, dynFileOffset, dynFileSize, DT_STRTAB)
                if (strVaddr != null) {
                    val strFileOffset = vaddrToOffset(loads, strVaddr)
                    if (strFileOffset != null) {
                        val maxLen = (bytes.size - strFileOffset).coerceAtLeast(0L)
                        return readDynamicEntries32(buf, bytes, dynFileOffset, dynFileSize, strFileOffset, maxLen)
                    }
                }
            }
        }
        return DynamicParsed(emptyList(), null, null)
    }

    private fun findDynamicTag64(buf: ByteBuffer, bytes: ByteArray, offset: Long, size: Long, targetTag: Long): Long? {
        var pos = offset.toInt()
        val end = minOf((offset + size).toInt(), bytes.size - 16)
        while (pos in 0..end) {
            val tag = buf.getLong(pos)
            val value = buf.getLong(pos + 8)
            if (tag == DT_NULL) break
            if (tag == targetTag) return value
            pos += 16
        }
        return null
    }

    private fun findDynamicTag32(buf: ByteBuffer, bytes: ByteArray, offset: Long, size: Long, targetTag: Long): Long? {
        var pos = offset.toInt()
        val end = minOf((offset + size).toInt(), bytes.size - 8)
        while (pos in 0..end) {
            val tag = buf.getInt(pos).toLong()
            val value = buf.getInt(pos + 4).toLong() and 0xFFFFFFFFL
            if (tag == DT_NULL) break
            if (tag == targetTag) return value
            pos += 8
        }
        return null
    }

    private fun readDynamicEntries64(
        buf: ByteBuffer,
        bytes: ByteArray,
        dynOffset: Long,
        dynSize: Long,
        strOffset: Long,
        strSize: Long,
    ): DynamicParsed {
        val needed = mutableListOf<String>()
        var soname: String? = null
        var runpath: String? = null
        var rpath: String? = null

        var pos = dynOffset.toInt()
        val end = minOf((dynOffset + dynSize).toInt(), bytes.size - 16)
        while (pos in 0..end) {
            val tag = buf.getLong(pos)
            val value = buf.getLong(pos + 8)
            if (tag == DT_NULL) break
            when (tag) {
                DT_NEEDED -> readCString(bytes, strOffset, strSize, value)?.let { needed.add(it) }
                DT_SONAME -> soname = readCString(bytes, strOffset, strSize, value)
                DT_RUNPATH -> runpath = readCString(bytes, strOffset, strSize, value)
                DT_RPATH -> rpath = readCString(bytes, strOffset, strSize, value)
            }
            pos += 16
        }
        return DynamicParsed(needed, soname, runpath ?: rpath)
    }

    private fun readDynamicEntries32(
        buf: ByteBuffer,
        bytes: ByteArray,
        dynOffset: Long,
        dynSize: Long,
        strOffset: Long,
        strSize: Long,
    ): DynamicParsed {
        val needed = mutableListOf<String>()
        var soname: String? = null
        var runpath: String? = null
        var rpath: String? = null

        var pos = dynOffset.toInt()
        val end = minOf((dynOffset + dynSize).toInt(), bytes.size - 8)
        while (pos in 0..end) {
            val tag = buf.getInt(pos).toLong()
            val value = buf.getInt(pos + 4).toLong() and 0xFFFFFFFFL
            if (tag == DT_NULL) break
            when (tag) {
                DT_NEEDED -> readCString(bytes, strOffset, strSize, value)?.let { needed.add(it) }
                DT_SONAME -> soname = readCString(bytes, strOffset, strSize, value)
                DT_RUNPATH -> runpath = readCString(bytes, strOffset, strSize, value)
                DT_RPATH -> rpath = readCString(bytes, strOffset, strSize, value)
            }
            pos += 8
        }
        return DynamicParsed(needed, soname, runpath ?: rpath)
    }

    private fun vaddrToOffset(loads: List<LoadSegment>, vaddr: Long): Long? {
        for (seg in loads) {
            if (vaddr >= seg.vaddr && vaddr < seg.vaddr + seg.filesz) {
                return seg.offset + (vaddr - seg.vaddr)
            }
        }
        return null
    }

    private fun readDynSym64(
        buf: ByteBuffer,
        bytes: ByteArray,
        symOffset: Long,
        symSize: Long,
        strOffset: Long,
        strSize: Long,
    ): List<String> = readDynSymTable(buf, bytes, symOffset, symSize, entryStride = 24, strOffset, strSize)

    private fun readDynSym32(
        buf: ByteBuffer,
        bytes: ByteArray,
        symOffset: Long,
        symSize: Long,
        strOffset: Long,
        strSize: Long,
    ): List<String> = readDynSymTable(buf, bytes, symOffset, symSize, entryStride = 16, strOffset, strSize)

    private fun readDynSymTable(
        buf: ByteBuffer,
        bytes: ByteArray,
        symOffset: Long,
        symSize: Long,
        entryStride: Int,
        strOffset: Long,
        strSize: Long,
    ): List<String> {
        val out = mutableListOf<String>()
        var pos = symOffset.toInt()
        val end = minOf((symOffset + symSize).toInt(), bytes.size - entryStride)
        while (pos in 0..end) {
            val stName = buf.getInt(pos).toLong() and 0xFFFFFFFFL
            if (stName > 0L) {
                val name = readCString(bytes, strOffset, strSize, stName)
                if (name != null && isFodRelevantSymbol(name)) {
                    out.add(name.take(180))
                    if (out.size >= 120) break
                }
            }
            pos += entryStride
        }
        return out
    }

    private fun isFodRelevantSymbol(sym: String): Boolean {
        val sl = sym.lowercase()
        return sl.contains("fod") ||
            sl.contains("udfps") ||
            sl.contains("hbm") ||
            sl.contains("fingerprint") ||
            sl.contains("biometric") ||
            sl.contains("goodix") ||
            sl.contains("optical") ||
            sl.contains("qsee") ||
            sl.contains("fingerdown") ||
            sl.contains("fingerup") ||
            sl.contains("illumination") ||
            sl.contains("dimlayer") ||
            sl.contains("xiaomi") ||
            sl.contains("extension")
    }

    private fun readCString(bytes: ByteArray, strTableOffset: Long, strTableSize: Long, strIdx: Long): String? {
        if (strIdx < 0 || strIdx >= strTableSize) return null
        val start = (strTableOffset + strIdx).toInt()
        if (start < 0 || start >= bytes.size) return null
        var end = start
        val limit = minOf(bytes.size, (strTableOffset + strTableSize).toInt())
        while (end < limit && bytes[end] != 0.toByte()) {
            end++
        }
        return if (end > start) String(bytes, start, end - start, Charsets.UTF_8) else null
    }
}
