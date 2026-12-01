<?php
/**
 * This file is a part of the phpMussel\Core package.
 * Homepage: https://phpmussel.github.io/
 *
 * PHPMUSSEL COPYRIGHT 2013 AND BEYOND BY THE PHPMUSSEL TEAM.
 *
 * License: GNU/GPLv2
 * @see LICENSE.txt
 *
 * This file: LZX decoder, as used by Cabinet (CAB) files (last modified: 2026.12.01).
 */

namespace phpMussel\Core;

/**
 * Decodes LZX data, as found in CAB files (where it's split into frames: one per
 * CFDATA block, each decoding to at most 32768 bytes).
 *
 * Written in PHP, so that it needs no extension. Nothing the data declares is
 * ever used to allocate anything, matches are only ever copied from data which
 * has already been decoded, and corrupt data sets the "Corrupt" property (it
 * never throws).
 *
 * Usage: construct it with the window size, then pass it each frame in order
 * (the payload of the CFDATA block, and the number of bytes it should decode to).
 *
 * @link https://learn.microsoft.com/en-us/previous-versions/bb417343(v=msdn.10)
 */
class LzxDecoder
{
    /** The size of a frame. */
    public const FRAME_SIZE = 32768;

    /** How many bits are looked up at once when decoding a Huffman code. */
    private const FAST_BITS = 10;

    /** @var bool Set when the data doesn't make sense (or isn't supported). */
    public $Corrupt = false;

    /** @var int The window size (as the number of bits; 15 to 21). */
    private $WindowBits = 0;

    /** @var int The window size. */
    private $WindowSize = 0;

    /** @var int The number of position slots. */
    private $Slots = 0;

    /** @var int The number of symbols in the main tree. */
    private $MainSize = 0;

    /** @var array How many extra bits each position slot has. */
    private static $Extra = [];

    /** @var array The base of each position slot. */
    private static $Base = [];

    /** @var string Everything decoded so far (before any E8 translation), which is also the window. */
    private $Win = '';

    /** @var int How many bytes have been returned (frames' worth). */
    private $Done = 0;

    /** @var int How many frames have been returned. */
    private $Frames = 0;

    /** @var string The payload of the frame being read. */
    private $In = '';

    /** @var int Where in the payload reading has reached. */
    private $Pos = 0;

    /** @var int The bit buffer. */
    private $Buf = 0;

    /** @var int How many bits are in the buffer. */
    private $Cnt = 0;

    /** @var bool Whether the header (E8 translation info) has been read. */
    private $HeaderDone = false;

    /** @var int The E8 translation size (zero when it isn't used). */
    private $IntelSize = 0;

    /** @var bool Whether E8 translation has started. */
    private $IntelStarted = false;

    /** @var int The type of the block being decoded (zero when between blocks). */
    private $BlockType = 0;

    /** @var int The size of the block being decoded. */
    private $BlockSize = 0;

    /** @var int How many bytes of the block are left. */
    private $Remaining = 0;

    /** @var bool Whether the first byte of the next frame is padding after an uncompressed block. */
    private $PadPending = false;

    /** @var int The repeated offsets. */
    private $R0 = 1;
    private $R1 = 1;
    private $R2 = 1;

    /** @var array The code lengths of the main tree (they carry over from block to block). */
    private $MainLens = [];

    /** @var array The code lengths of the length tree (they carry over too). */
    private $LenLens = [];

    /** @var array|null The main tree. */
    private $MainTree = null;

    /** @var array|null The length tree. */
    private $LenTree = null;

    /** @var array|null The aligned offset tree. */
    private $AlignTree = null;

    /**
     * Construct the object.
     *
     * @param int $WindowBits The window size, as a number of bits (15 to 21; it's in the folder's compression type).
     */
    public function __construct(int $WindowBits)
    {
        if ($WindowBits < 15 || $WindowBits > 21) {
            $this->Corrupt = true;
            return;
        }
        if (self::$Base === []) {
            $Extra = [];
            $Base = [];
            for ($I = 0, $J = 0; $I <= 50; $I += 2) {
                $Extra[$I] = $Extra[$I + 1] = $J;
                if ($I !== 0 && $J < 17) {
                    $J++;
                }
            }
            for ($I = 0, $J = 0; $I <= 51; $I++) {
                $Base[$I] = $J;
                $J += 1 << $Extra[$I];
            }
            self::$Extra = $Extra;
            self::$Base = $Base;
        }
        $this->WindowBits = $WindowBits;
        $this->WindowSize = 1 << $WindowBits;
        $this->Slots = $WindowBits === 21 ? 50 : ($WindowBits === 20 ? 42 : $WindowBits * 2);
        $this->MainSize = 256 + $this->Slots * 8;
        $this->MainLens = \array_fill(0, $this->MainSize, 0);
        $this->LenLens = \array_fill(0, 249, 0);
    }

    /**
     * Decodes the next frame.
     *
     * @param string $Payload The frame as it's stored.
     * @param int $Size How many bytes it should decode to.
     * @return string|null The decoded frame, or null if it couldn't be decoded.
     */
    public function frame(string $Payload, int $Size): ?string
    {
        if ($this->Corrupt || $Size < 1 || $Size > self::FRAME_SIZE) {
            $this->Corrupt = true;
            return null;
        }
        $this->In = $Payload;
        $this->Pos = 0;
        $this->Buf = 0;
        $this->Cnt = 0;
        $PayloadLen = \strlen($Payload);
        if ($this->PadPending) {
            $this->PadPending = false;
            $this->Pos = 1;
        }
        $FrameStart = $this->Done;
        $FrameEnd = $FrameStart + $Size;
        $W = $this->Win;
        $this->Win = '';

        if (!$this->HeaderDone) {
            $this->HeaderDone = true;
            if ($this->bits(1) === 1) {
                $High = $this->bits(16);
                $this->IntelSize = ($High << 16) | $this->bits(16);
            }
        }

        while (\strlen($W) < $FrameEnd && !$this->Corrupt) {
            if ($this->Remaining <= 0 && !$this->blockHeader()) {
                break;
            }
            $Type = $this->BlockType;
            if ($Type === 3) {
                $Before = \strlen($W);
                $Take = \min($this->Remaining, $FrameEnd - $Before, $PayloadLen - $this->Pos);
                if ($Take <= 0) {
                    $this->Corrupt = true;
                    break;
                }
                $W .= \substr($this->In, $this->Pos, $Take);
                $this->Pos += $Take;
                $this->Remaining -= $Take;
                if ($this->Remaining === 0 && ($this->BlockSize & 1)) {
                    if ($this->Pos < $PayloadLen) {
                        $this->Pos++;
                    } else {
                        $this->PadPending = true;
                    }
                }
                continue;
            }

            /** Verbatim and aligned offset blocks. */
            $Aligned = $Type === 2;
            $Main = $this->MainTree;
            $Length = $this->LenTree;
            $Align = $this->AlignTree;
            $Remaining = $this->Remaining;
            $Extra = self::$Extra;
            $Base = self::$Base;
            $R0 = $this->R0;
            $R1 = $this->R1;
            $R2 = $this->R2;
            $Len = \strlen($W);
            while ($Remaining > 0 && $Len < $FrameEnd) {
                $Sym = $this->sym($Main);
                if ($Sym < 0) {
                    $this->Corrupt = true;
                    break 2;
                }
                if ($Sym < 256) {
                    $W .= \chr($Sym);
                    $Remaining--;
                    $Len++;
                    continue;
                }
                $Sym -= 256;
                $Match = $Sym & 7;
                if ($Match === 7) {
                    $Foot = $this->sym($Length);
                    if ($Foot < 0) {
                        $this->Corrupt = true;
                        break 2;
                    }
                    $Match += $Foot;
                }
                $Match += 2;
                $Slot = $Sym >> 3;
                if ($Slot === 0) {
                    $Dist = $R0;
                } elseif ($Slot === 1) {
                    $Dist = $R1;
                    $R1 = $R0;
                    $R0 = $Dist;
                } elseif ($Slot === 2) {
                    $Dist = $R2;
                    $R2 = $R0;
                    $R0 = $Dist;
                } else {
                    $Bits = $Extra[$Slot];
                    if ($Aligned && $Bits >= 3) {
                        $Value = $Bits > 3 ? $this->bits($Bits - 3) << 3 : 0;
                        $Low = $this->sym($Align);
                        if ($Low < 0) {
                            $this->Corrupt = true;
                            break 2;
                        }
                        $Value += $Low;
                    } else {
                        $Value = $this->bits($Bits);
                    }
                    $Dist = $Base[$Slot] - 2 + $Value;
                    $R2 = $R1;
                    $R1 = $R0;
                    $R0 = $Dist;
                }
                if ($Dist < 1 || $Dist > $Len || $Dist > $this->WindowSize || $Match > $Remaining) {
                    $this->Corrupt = true;
                    break 2;
                }
                if ($Dist >= $Match) {
                    $W .= \substr($W, $Len - $Dist, $Match);
                } else {
                    $W .= \substr(\str_repeat(\substr($W, $Len - $Dist, $Dist), \intdiv($Match, $Dist) + 1), 0, $Match);
                }
                $Len += $Match;
                $Remaining -= $Match;
            }
            $this->Remaining = $Remaining;
            $this->R0 = $R0;
            $this->R1 = $R1;
            $this->R2 = $R2;
        }

        if ($this->Corrupt || \strlen($W) < $FrameEnd) {
            $this->Corrupt = true;
            $this->Win = $W;
            return null;
        }

        /** The bit stream is realigned at the end of each frame. If more was read than there is, the frame was cut short. */
        $this->Pos -= ($this->Cnt >> 4) << 1;
        if ($this->Pos > $PayloadLen + 1) {
            $this->Corrupt = true;
            $this->Win = $W;
            return null;
        }

        $Frame = \substr($W, $FrameStart, $Size);
        $this->Win = $W;
        $this->Done = $FrameEnd;
        if ($this->IntelStarted && $this->IntelSize !== 0 && $this->Frames < 32768) {
            $Frame = $this->e8($Frame, $FrameStart);
        }
        $this->Frames++;
        return $Frame;
    }

    /**
     * Reads a block header (and the trees which come with it).
     *
     * @return bool False when it didn't make sense.
     */
    private function blockHeader(): bool
    {
        $Type = $this->bits(3);
        $Size = $this->bits(24);
        if ($Type < 1 || $Type > 3 || $Size < 1) {
            $this->Corrupt = true;
            return false;
        }
        $this->BlockType = $Type;
        $this->BlockSize = $Size;
        $this->Remaining = $Size;
        if ($Type === 3) {
            /** Skip to the next 16-bit boundary (a whole word when already on one), then back up over anything prefetched. */
            $Drop = $this->Cnt & 15;
            if ($Drop === 0) {
                $this->need(16);
            }
            $this->Pos -= ($this->Cnt >> 4) << 1;
            $this->Cnt = 0;
            $this->Buf = 0;
            if ($Drop === 0) {
                $this->Pos += 2;
            }
            if ($this->Pos + 12 > \strlen($this->In)) {
                $this->Corrupt = true;
                return false;
            }
            $R = \unpack('V3', \substr($this->In, $this->Pos, 12));
            $this->R0 = $R[1];
            $this->R1 = $R[2];
            $this->R2 = $R[3];
            $this->Pos += 12;
            $this->IntelStarted = true;
            return true;
        }
        $this->AlignTree = null;
        if ($Type === 2) {
            $Lens = [];
            for ($I = 0; $I < 8; $I++) {
                $Lens[] = $this->bits(3);
            }
            $this->AlignTree = $this->tree($Lens, 8);
            if ($this->AlignTree === null) {
                $this->Corrupt = true;
                return false;
            }
        }
        if (
            !$this->readLens($this->MainLens, 0, 256) ||
            !$this->readLens($this->MainLens, 256, $this->MainSize) ||
            !$this->readLens($this->LenLens, 0, 249)
        ) {
            $this->Corrupt = true;
            return false;
        }
        $this->MainTree = $this->tree($this->MainLens, $this->MainSize);
        $this->LenTree = $this->tree($this->LenLens, 249);
        if ($this->MainTree === null || $this->LenTree === null) {
            $this->Corrupt = true;
            return false;
        }
        if ($this->MainLens[0xE8] !== 0) {
            $this->IntelStarted = true;
        }
        return true;
    }

    /**
     * Reads a run of code lengths (which are stored as the difference from the previous block's).
     *
     * @param array $Lens The code lengths (updated in place).
     * @param int $First The first symbol.
     * @param int $Last One after the last symbol.
     * @return bool False when it didn't make sense.
     */
    private function readLens(array &$Lens, int $First, int $Last): bool
    {
        $Pre = [];
        for ($I = 0; $I < 20; $I++) {
            $Pre[] = $this->bits(4);
        }
        $Tree = $this->tree($Pre, 20);
        if ($Tree === null || isset($Tree['Empty'])) {
            return false;
        }
        for ($X = $First; $X < $Last;) {
            $Sym = $this->sym($Tree);
            if ($Sym < 0) {
                return false;
            }
            if ($Sym <= 16) {
                $Lens[$X] = ($Lens[$X] - $Sym + 17) % 17;
                $X++;
                continue;
            }
            if ($Sym === 17) {
                $Run = $this->bits(4) + 4;
                $Value = null;
            } elseif ($Sym === 18) {
                $Run = $this->bits(5) + 20;
                $Value = null;
            } else {
                $Run = $this->bits(1) + 4;
                $Next = $this->sym($Tree);
                if ($Next < 0 || $Next > 16) {
                    return false;
                }
                $Value = ($Lens[$X] - $Next + 17) % 17;
            }

            /** (A run all gets the same length, which is worked out from the first one's previous length.) */
            for ($End = \min($X + $Run, $Last); $X < $End; $X++) {
                $Lens[$X] = $Value ?? 0;
            }
        }
        return true;
    }

    /**
     * Builds a decoding table from code lengths.
     *
     * @param array $Lens The code lengths.
     * @param int $Count How many symbols there are.
     * @return array|null The table (with only an "Empty" key when no symbol has a code), or null if the lengths can't be a code.
     */
    private function tree(array $Lens, int $Count): ?array
    {
        $Counts = \array_fill(0, 17, 0);
        for ($I = 0; $I < $Count; $I++) {
            $Counts[$Lens[$I]]++;
        }
        if ($Counts[0] === $Count) {
            return ['Empty' => true];
        }
        $Counts[0] = 0;

        /** Must be a complete code. */
        $Left = 1;
        for ($L = 1; $L <= 16; $L++) {
            $Left = ($Left << 1) - $Counts[$L];
            if ($Left < 0) {
                return null;
            }
        }
        if ($Left !== 0) {
            return null;
        }
        $First = [];
        $Offset = [];
        $Code = 0;
        $Index = 0;
        for ($L = 1; $L <= 16; $L++) {
            $First[$L] = $Code;
            $Offset[$L] = $Index;
            $Code = ($Code + $Counts[$L]) << 1;
            $Index += $Counts[$L];
        }
        $Sorted = [];
        $Next = $First;
        $Fast = \array_fill(0, 1 << self::FAST_BITS, -1);
        for ($Sym = 0; $Sym < $Count; $Sym++) {
            $L = $Lens[$Sym];
            if ($L === 0) {
                continue;
            }
            $Assigned = $Next[$L]++;
            $Sorted[$Offset[$L] + $Assigned - $First[$L]] = $Sym;
            if ($L <= self::FAST_BITS) {
                $Shift = self::FAST_BITS - $L;
                $Entry = ($Sym << 5) | $L;
                for ($J = $Assigned << $Shift, $End = ($Assigned + 1) << $Shift; $J < $End; $J++) {
                    $Fast[$J] = $Entry;
                }
            }
        }
        return ['Fast' => $Fast, 'First' => $First, 'Counts' => $Counts, 'Offset' => $Offset, 'Sorted' => $Sorted];
    }

    /**
     * Decodes one symbol.
     *
     * @param array $Tree The tree.
     * @return int The symbol, or -1 when there isn't a valid one.
     */
    private function sym(array $Tree): int
    {
        if (isset($Tree['Empty'])) {
            return -1;
        }
        while ($this->Cnt < 16) {
            $this->word();
        }
        $Peek = ($this->Buf >> ($this->Cnt - 16)) & 0xFFFF;
        $Entry = $Tree['Fast'][$Peek >> (16 - self::FAST_BITS)];
        if ($Entry >= 0) {
            $L = $Entry & 31;
            $this->Cnt -= $L;
            $this->Buf &= (1 << $this->Cnt) - 1;
            return $Entry >> 5;
        }
        for ($L = self::FAST_BITS + 1; $L <= 16; $L++) {
            $Code = $Peek >> (16 - $L);
            if ($Code < $Tree['First'][$L] + $Tree['Counts'][$L]) {
                $this->Cnt -= $L;
                $this->Buf &= (1 << $this->Cnt) - 1;
                return $Tree['Sorted'][$Tree['Offset'][$L] + $Code - $Tree['First'][$L]] ?? -1;
            }
        }
        return -1;
    }

    /**
     * Reads the next 16 bits into the buffer (zeroes after the end of the payload).
     */
    private function word(): void
    {
        $P = $this->Pos;
        $Word = $P + 1 < \strlen($this->In) ? \ord($this->In[$P]) | (\ord($this->In[$P + 1]) << 8) : 0;
        $this->Buf = ($this->Buf << 16) | $Word;
        $this->Cnt += 16;
        $this->Pos = $P + 2;
    }

    /**
     * Makes sure at least a certain number of bits are in the buffer.
     *
     * @param int $N How many.
     */
    private function need(int $N): void
    {
        while ($this->Cnt < $N) {
            $this->word();
        }
    }

    /**
     * Reads bits (most significant first).
     *
     * @param int $N How many (up to 24).
     * @return int
     */
    private function bits(int $N): int
    {
        if ($N === 0) {
            return 0;
        }
        while ($this->Cnt < $N) {
            $this->word();
        }
        $this->Cnt -= $N;
        $Value = ($this->Buf >> $this->Cnt) & ((1 << $N) - 1);
        $this->Buf &= (1 << $this->Cnt) - 1;
        return $Value;
    }

    /**
     * Reverses the translation of the targets of x86 CALL instructions.
     *
     * @param string $Frame The frame.
     * @param int $At Where in the whole of the data the frame begins.
     * @return string
     */
    private function e8(string $Frame, int $At): string
    {
        $Size = \strlen($Frame);
        if ($Size <= 10) {
            return $Frame;
        }
        $End = $Size - 10;
        $Pieces = [];
        $Last = 0;
        $FileSize = $this->IntelSize;
        for ($I = 0; ($I = \strpos($Frame, "\xE8", $I)) !== false && $I < $End;) {
            $V = \unpack('V', \substr($Frame, $I + 1, 4))[1];
            if ($V >= 0x80000000) {
                $V -= 0x100000000;
            }
            $Pos = $At + $I;
            if ($V >= -$Pos && $V < $FileSize) {
                $Rel = $V >= 0 ? $V - $Pos : $V + $FileSize;
                $Pieces[] = \substr($Frame, $Last, $I + 1 - $Last);
                $Pieces[] = \pack('V', $Rel & 0xFFFFFFFF);
                $Last = $I + 5;
            }
            $I += 5;
        }
        if ($Pieces === []) {
            return $Frame;
        }
        $Pieces[] = \substr($Frame, $Last);
        return \implode('', $Pieces);
    }
}
