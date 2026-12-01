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
 * This file: Compression handler (last modified: 2026.12.01).
 */

namespace phpMussel\Core;

/**
 * Decompresses data (GZ, BZ, and LZF), while limiting how large the result of
 * decompressing can be, so that decompression bombs (small amounts of data
 * which expand into enormous amounts of data) can't exhaust the system's
 * memory. Data which would decompress to more than the limit is cut off at the
 * limit (what's within the limit is still decompressed, and can be scanned).
 */
class CompressionHandler
{
    /**
     * @var int Default maximum size (in bytes) that decompressing may produce.
     */
    public const DEFAULT_MAX_SIZE = 33554432;

    /**
     * @var int Maximum number of times data will be decompressed in a row
     *      (each layer of compression within compression counts as one).
     */
    private const MAX_LAYERS = 16;

    /**
     * @var int How much to read or decompress at a time (in bytes).
     */
    private const CHUNK = 8192;

    /** The magic number at the start of every xz stream. */
    private const XZ_MAGIC = "\xFD7zXZ\0";

    /** What to use as the time budget (in seconds) when PHP doesn't limit execution time. */
    private const DEFAULT_TIME_BUDGET = 30.0;

    /** The most blocks of one xz stream, or streams in one xz file, that will be followed. */
    private const MAX_XZ_BLOCKS = 1000000;

    /**
     * @var int Maximum size (in bytes) that decompressing may produce.
     */
    private $MaxSize = self::DEFAULT_MAX_SIZE;

    /**
     * @var string Where temporary files may be written (needed for BZ).
     */
    private $TempPath = '';

    /**
     * @var string The data to be worked upon.
     */
    public $Data = '';

    /**
     * @var bool Set to true when decompressing had to stop at a limit (the size
     *      limit, or the limit on layers of compression), meaning that the data
     *      isn't everything there was to scan.
     */
    public $Truncated = false;

    /** @var float How much time (in seconds) is left for decoding with the decoders written in PHP (LZMA, Zstandard and, without the bz2 extension, BZip2). */
    private $TimeLeft = 0.0;

    /**
     * Constructor.
     *
     * @param string $Data The data to be worked upon.
     * @param int $MaxSize Maximum size (in bytes) that decompressing may produce (zero or less for the default).
     * @param string $TempPath Where temporary files may be written (empty for the system's default location).
     * @param float $TimeBudget The most time (in seconds) to spend on decoding in total with the decoders written in PHP (zero or less to base it on PHP's execution time limit).
     * @return void
     */
    public function __construct(string $Data, int $MaxSize = 0, string $TempPath = '', float $TimeBudget = 0.0)
    {
        $this->Data = $Data;
        if ($MaxSize > 0) {
            $this->MaxSize = $MaxSize;
        }
        $this->TempPath = $TempPath;
        if ($TimeBudget <= 0.0) {
            $Max = (float)\ini_get('max_execution_time');
            $TimeBudget = $Max > 0.0 ? $Max / 3 : self::DEFAULT_TIME_BUDGET;
        }
        $this->TimeLeft = $TimeBudget;
    }

    /**
     * Try to decompress using GZ.
     *
     * @return int 0 = Success. 1 = Missing prerequisite. 2 = Failure.
     */
    public function TryGz(): int
    {
        /** Guard. */
        if (\substr($this->Data, 0, 2) !== "\x1F\x8B") {
            return 2;
        }

        /** Continue. */
        return $this->decompressGz();
    }

    /**
     * Try to decompress using BZ.
     *
     * @return int 0 = Success. 1 = Missing prerequisite. 2 = Failure.
     */
    public function TryBz(): int
    {
        /** Guard. */
        if (\substr($this->Data, 0, 3) !== "\x42\x5A\x68") {
            return 2;
        }

        /** Continue. */
        return $this->decompressBz();
    }

    /**
     * Try to decompress using XZ (every stream, and every block of each).
     *
     * @return int 0 = Success. 1 = Missing prerequisite. 2 = Failure.
     */
    public function TryXz(): int
    {
        /** Guard. */
        if (\substr($this->Data, 0, 6) !== self::XZ_MAGIC) {
            return 2;
        }

        /** Continue. */
        return $this->decompressXz();
    }

    /**
     * Try to decompress using Zstandard (every frame in the data).
     *
     * @return int 0 = Success. 1 = Missing prerequisite. 2 = Failure.
     */
    public function TryZstd(): int
    {
        /** Guard. */
        if (!ZstdDecoder::looksLikeZstd($this->Data)) {
            return 2;
        }

        /** Continue. */
        return $this->decompressZstd();
    }

    /**
     * Try to decompress using LZW (the Unix "compress" utility's ".Z" format).
     *
     * @return int 0 = Success. 1 = Missing prerequisite. 2 = Failure.
     */
    public function TryLzw(): int
    {
        /** Guard. */
        if (!LzwDecoder::looksLikeCompress($this->Data)) {
            return 2;
        }

        /** Continue. */
        return $this->decompressLzw();
    }

    /**
     * Try to decompress using LZMA (the old ".lzma" format, also known as "LZMA_Alone").
     *
     * @return int 0 = Success. 1 = Missing prerequisite. 2 = Failure.
     */
    public function TryLzma(): int
    {
        /** Guard (this format has no magic number, so be strict about what the header looks like). */
        if (\strlen($this->Data) < 18 || $this->Data[13] !== "\0") {
            return 2;
        }
        $Props = \ord($this->Data[0]);
        $Dict = \unpack('V', $this->Data, 1)[1];
        $Size = \unpack('P', $this->Data, 5)[1];
        if (
            $Props >= 225 ||
            $Props % 9 + \intdiv($Props % 45, 9) > 4 ||
            $Dict < 4096 ||
            ($Dict !== 0xFFFFFFFF && ($Dict & ($Dict - 1)) !== 0 && $Dict !== 3 * ($Dict & -$Dict)) ||
            ($Size !== -1 && ($Size < 0 || $Size >= 0x4000000000))
        ) {
            return 2;
        }

        /** Continue. */
        return $this->decompressLzma($Props, $Size);
    }

    /**
     * Try to decompress using LZF.
     *
     * @return int 0 = Success. 1 = Missing prerequisite. 2 = Failure.
     */
    public function TryLzf(): int
    {
        /** Guard. */
        if (!\function_exists('lzf_decompress')) {
            return 1;
        }

        /** LZF doesn't tell us how large the result will be, so work it out first. */
        $Length = self::lzfPrefixLength($this->Data, $this->effectiveMaxSize());
        if ($Length < 1) {
            return 2;
        }
        $Try = \lzf_decompress($Length < \strlen($this->Data) ? \substr($this->Data, 0, $Length) : $this->Data);
        if ($Length < \strlen($this->Data)) {
            $this->Truncated = true;
        }

        /** Success. */
        if ($Try !== false && \is_string($Try)) {
            $this->Data = $Try;
            return 0;
        }

        /** Failure. */
        return 2;
    }

    /**
     * Try everything.
     *
     * @return bool The state of the data before and after trying is the same when true is
     *      returned, different when false is returned.
     */
    public function TryEverything(): bool
    {
        /** Fetch original data state. */
        $Original = $this->Data;

        /**
         * Seeing as we're effectively guessing which compression format has
         * been used, and possibly it mightn't be compressed at all, there'll
         * definitely be useless warnings and notices generated. So, let's
         * silence them.
         */
        \set_error_handler(function ($errno, $errstr, $errfile, $errline) {
        });

        /** Loop until data state doesn't change anymore (or until we've gone far enough). */
        for ($Layer = 0; $Layer < self::MAX_LAYERS; $Layer++) {
            if ($this->TryGz() === 0) {
                continue;
            }
            if ($this->TryBz() === 0) {
                continue;
            }
            if ($this->TryXz() === 0) {
                continue;
            }
            if ($this->TryZstd() === 0) {
                continue;
            }
            if ($this->TryLzw() === 0) {
                continue;
            }
            if ($this->TryLzma() === 0) {
                continue;
            }
            if ($this->TryLzf() === 0) {
                continue;
            }
            break;
        }
        if ($Layer >= self::MAX_LAYERS) {
            $this->Truncated = true;
        }

        /** We're done guessing, so we'll restore the previous error handler. */
        \restore_error_handler();

        /**
         * Compare original data state against current data state, and return
         * whether they're the same or different. If the same, then data
         * probably wasn't compressed to begin with.
         */
        return ($Original === $this->Data);
    }

    /**
     * Works out the maximum size (in bytes) that decompressing may produce.
     *
     * Scanning data needs several times as much memory as the data itself
     * takes up, so on systems where PHP is allowed relatively little memory,
     * the limit is reduced accordingly (otherwise, a decompression bomb could
     * still exhaust the memory available, even with a limit in place).
     *
     * @return int The maximum size.
     */
    private function effectiveMaxSize(): int
    {
        $Headroom = ArchiveHandler::memoryHeadroom(\PHP_INT_MAX);
        return \min($this->MaxSize, \max(1048576, \intdiv($Headroom, 8)));
    }

    /**
     * Decompresses Zstandard data (every frame), up to the size limit.
     *
     * @return int 0 = Success. 2 = Failure.
     */
    private function decompressZstd(): int
    {
        $Max = $this->effectiveMaxSize();
        $Started = \microtime(true);
        if ($this->TimeLeft <= 0.0) {
            $this->Truncated = true;
            return 2;
        }
        $Decoder = new ZstdDecoder($Max, $Started + $this->TimeLeft);
        $Out = $Decoder->decode($this->Data);
        $this->TimeLeft -= \microtime(true) - $Started;

        /** Cut short (by a limit, by needing a dictionary, or by damage), meaning that there might be more to scan than what we've got. */
        if ($Decoder->Truncated || ($Decoder->Corrupt && $Out !== '')) {
            $this->Truncated = true;
        }

        /** Nothing usable. */
        if ($Out === '') {
            return 2;
        }
        $this->Data = $Out;
        return 0;
    }

    /**
     * Decompresses LZW data (as made by the Unix "compress" utility), up to the size limit.
     *
     * @return int 0 = Success. 2 = Failure.
     */
    private function decompressLzw(): int
    {
        $Max = $this->effectiveMaxSize();
        $Started = \microtime(true);
        if ($this->TimeLeft <= 0.0) {
            $this->Truncated = true;
            return 2;
        }
        $Decoder = new LzwDecoder($Max, $Started + $this->TimeLeft);
        $Out = $Decoder->decode($this->Data);
        $this->TimeLeft -= \microtime(true) - $Started;

        /** Cut short (by a limit, or by damage), meaning that there might be more to scan than what we've got. */
        if ($Decoder->Truncated || ($Decoder->Corrupt && $Out !== '')) {
            $this->Truncated = true;
        }

        /** Nothing usable. */
        if ($Out === '') {
            return 2;
        }
        $this->Data = $Out;
        return 0;
    }

    /**
     * Decompresses a ".lzma" file's data, up to the size limit.
     *
     * @param int $Props The properties byte.
     * @param int $Size The size the data declares it has (-1 if it doesn't say).
     * @return int 0 = Success. 2 = Failure.
     */
    private function decompressLzma(int $Props, int $Size): int
    {
        $Max = $this->effectiveMaxSize();
        $Started = \microtime(true);
        if ($this->TimeLeft <= 0.0) {
            $this->Truncated = true;
            return 2;
        }
        $Decoder = new LzmaDecoder($Max, $Started + $this->TimeLeft);
        $Out = $Decoder->decodeLzma(\substr($this->Data, 13), $Props, $Size);
        $this->TimeLeft -= \microtime(true) - $Started;
        if ($Decoder->Corrupt || $Out === '' || ($Size >= 0 && \strlen($Out) < \min($Size, $Max) && !$Decoder->Truncated)) {
            /** Not LZMA data after all (or too damaged to be worth anything). */
            if ($Decoder->Truncated) {
                $this->Truncated = true;
            }
            return 2;
        }
        if ($Decoder->Truncated) {
            $this->Truncated = true;
        }
        $this->Data = $Out;
        return 0;
    }

    /**
     * Reads an xz variable length integer.
     *
     * @param string $In The data.
     * @param int $P Where to read from (moved ahead).
     * @return int The integer (or -1 when it isn't valid).
     */
    private static function xzNumber(string $In, int &$P): int
    {
        $Value = 0;
        for ($I = 0; $I < 9; $I++) {
            if ($P >= \strlen($In)) {
                return -1;
            }
            $Byte = \ord($In[$P++]);
            if ($I === 8 && $Byte > 0x7F) {
                return -1;
            }
            $Value |= ($Byte & 0x7F) << (7 * $I);
            if ($Value < 0) {
                return -1;
            }
            if (($Byte & 0x80) === 0) {
                return $Byte === 0 && $I > 0 ? -1 : $Value;
            }
        }
        return -1;
    }

    /**
     * Decompresses xz data (every block of every stream), up to the size limit.
     *
     * @return int 0 = Success. 2 = Failure.
     */
    private function decompressXz(): int
    {
        $In = $this->Data;
        $Len = \strlen($In);
        $Max = $this->effectiveMaxSize();
        $Out = '';
        $P = 0;
        $Blocks = 0;
        $Ok = true;
        while ($Ok && \substr($In, $P, 6) === self::XZ_MAGIC) {
            /** The stream header (magic, flags, CRC32), which tells us how big each block's check is. */
            if ($P + 12 > $Len || \ord($In[$P + 6]) !== 0 || (\ord($In[$P + 7]) & 0xF0) !== 0) {
                $Ok = false;
                break;
            }
            $Check = \ord($In[$P + 7]) & 0x0F;
            $CheckSize = $Check === 0 ? 0 : 4 << \intdiv($Check - 1, 3);
            $P += 12;
            while (true) {
                if ($P >= $Len) {
                    $Ok = false;
                    break 2;
                }
                if ($In[$P] === "\0") {
                    /** The index, which follows the last block. Skip it, and the stream footer. */
                    $Start = $P++;
                    $Records = self::xzNumber($In, $P);
                    if ($Records < 0 || $Records > $Len) {
                        $Ok = false;
                        break 2;
                    }
                    for ($I = 0; $I < $Records * 2; $I++) {
                        if (self::xzNumber($In, $P) < 0) {
                            $Ok = false;
                            break 3;
                        }
                    }
                    $P = $Start + ((($P - $Start) + 3) & ~3) + 4 + 12;
                    break;
                }
                if (++$Blocks > self::MAX_XZ_BLOCKS) {
                    $Ok = false;
                    $this->Truncated = true;
                    break 2;
                }

                /** The block header. */
                $HeaderSize = (\ord($In[$P]) + 1) * 4;
                if ($P + $HeaderSize > $Len || $HeaderSize < 8) {
                    $Ok = false;
                    break 2;
                }
                $Header = \substr($In, $P, $HeaderSize);
                $Flags = \ord($Header[1]);
                $Q = 2;
                if (($Flags & 0x3C) !== 0) {
                    $Ok = false;
                    break 2;
                }
                if (($Flags & 0x40) !== 0 && self::xzNumber($Header, $Q) < 0) {
                    $Ok = false;
                    break 2;
                }
                if (($Flags & 0x80) !== 0 && self::xzNumber($Header, $Q) < 0) {
                    $Ok = false;
                    break 2;
                }
                $Filters = [];
                for ($I = 0, $Count = ($Flags & 3) + 1; $I < $Count; $I++) {
                    $Id = self::xzNumber($Header, $Q);
                    $PropSize = self::xzNumber($Header, $Q);
                    if ($Id < 0 || $PropSize < 0 || $Q + $PropSize > $HeaderSize - 4) {
                        $Ok = false;
                        break 3;
                    }
                    $Filters[] = [$Id, \substr($Header, $Q, $PropSize)];
                    $Q += $PropSize;
                }
                if ($Filters[$Count - 1][0] !== 0x21 || $Filters[$Count - 1][1] === '') {
                    $Ok = false;
                    break 2;
                }
                $P += $HeaderSize;

                /** Anything that can't be reversed leaves the rest of the data unexposed. */
                $Chain = [];
                foreach (\array_slice($Filters, 0, -1) as $Filter) {
                    $Method = [0x03 => 'delta', 0x04 => 'x86', 0x05 => 'powerPc', 0x07 => 'arm', 0x08 => 'armThumb', 0x09 => 'sparc', 0x0A => 'arm64'][$Filter[0]] ?? null;
                    if ($Method === null) {
                        $this->Truncated = true;
                        $Ok = false;
                        break 3;
                    }
                    $Chain[] = [$Method, $Filter[0] === 0x03 ? \ord($Filter[1][0] ?? "\0") + 1 : 0];
                }

                /** The block's data. */
                $Room = $Max - \strlen($Out);
                if ($this->TimeLeft <= 0.0) {
                    $this->Truncated = true;
                    $Ok = false;
                    break 2;
                }
                $Started = \microtime(true);
                $Decoder = new LzmaDecoder($Room, $Started + $this->TimeLeft);
                $Block = $Decoder->decodeLzma2($In, $P);
                $this->TimeLeft -= \microtime(true) - $Started;
                foreach (\array_reverse($Chain) as $Step) {
                    $Block = $Step[0] === 'delta' ? CodecFilters::delta($Block, $Step[1]) : CodecFilters::{$Step[0]}($Block);
                }
                $Out .= $Block;
                if ($Decoder->Truncated) {
                    $this->Truncated = true;
                }
                if ($Decoder->Truncated || $Decoder->Corrupt || $Decoder->Consumed < 1) {
                    if ($Decoder->Corrupt) {
                        $this->Truncated = true;
                    }
                    $Ok = false;
                    break 2;
                }
                $P += (($Decoder->Consumed + 3) & ~3) + $CheckSize;
            }

            /** Streams can be followed by padding (null bytes in multiples of four), and then by another stream. */
            while ($P + 4 <= $Len && \substr($In, $P, 4) === "\0\0\0\0") {
                $P += 4;
            }
        }
        if ($Out === '') {
            return 2;
        }

        /** If we stopped early, then what came after the point where we stopped wasn't exposed. */
        if (!$Ok) {
            $this->Truncated = true;
        }
        $this->Data = $Out;
        return 0;
    }

    /**
     * Decompresses GZ data (every member), up to the size limit.
     *
     * @return int 0 = Success. 1 = Missing prerequisite. 2 = Failure.
     */
    private function decompressGz(): int
    {
        /** Guard. */
        if (!\function_exists('inflate_init')) {
            return 1;
        }

        /** Damaged data is expected (and inflate_add warns about it), so silence the warnings. */
        $Max = $this->effectiveMaxSize();
        \set_error_handler(function (): bool {
            return true;
        });
        $Out = '';
        $Finished = false;
        $Cut = false;
        $Ended = false;
        $Start = 0;
        $Len = \strlen($this->Data);

        /** GZ data can consist of several members in a row (decompressing all of them is what gunzip, 7-Zip, etc would do). */
        while ($Start < $Len && \strlen($Out) < $Max && ($Context = \inflate_init(\ZLIB_ENCODING_GZIP)) !== false) {
            $Ended = false;
            for ($Offset = $Start; $Offset < $Len; $Offset += self::CHUNK) {
                $Piece = \inflate_add($Context, \substr($this->Data, $Offset, self::CHUNK));
                if ($Piece === false) {
                    break;
                }
                if (\strlen($Out) + \strlen($Piece) > $Max) {
                    $Piece = \substr($Piece, 0, $Max - \strlen($Out));
                    $Cut = true;
                }
                $Out .= $Piece;
                if (\inflate_get_status($Context) === \ZLIB_STREAM_END) {
                    $Ended = true;
                    break;
                }
                if (\strlen($Out) >= $Max) {
                    break;
                }
            }
            if (!$Ended) {
                break;
            }
            $Finished = true;
            $Start += \inflate_get_read_len($Context);
            if (\substr($this->Data, $Start, 2) !== "\x1F\x8B") {
                break;
            }
        }
        \restore_error_handler();
        if (!$Finished && $Out === '') {
            return 2;
        }
        if (\strlen($Out) >= $Max && ($Cut || !$Ended || \substr($this->Data, $Start, 2) === "\x1F\x8B")) {
            $this->Truncated = true;
        }
        $this->Data = $Out;
        return 0;
    }

    /**
     * Decompresses BZ data, up to the size limit.
     *
     * @return int 0 = Success. 1 = Missing prerequisite. 2 = Failure.
     */
    private function decompressBz(): int
    {
        /**
         * Without the extension, there's a (slower) decoder written in PHP. It's
         * also needed when there's more than one stream (as tools which compress in
         * parallel, such as pbzip2, produce), because the extension stops reading at
         * the end of the first one, which would leave everything after it unscanned.
         */
        if (
            !\function_exists('bzopen') ||
            \preg_match('~BZh[1-9](?:\x31\x41\x59\x26\x53\x59|\x17\x72\x45\x38\x50\x90)~', $this->Data, $Later, 0, 4) === 1
        ) {
            return $this->decompressBzPure();
        }

        /**
         * PHP can only limit how much BZ data is decompressed at once when reading
         * from a file, so we need a temporary file for this.
         */
        $TempPath = $this->TempPath !== '' ? $this->TempPath : \sys_get_temp_dir();
        $Temp = new TemporaryFileHandler($this->Data, $TempPath);
        if ($Temp->Filename === '') {
            return 2;
        }

        $Max = $this->effectiveMaxSize();
        \set_error_handler(function (): bool {
            return true;
        });
        $Out = '';
        $Failed = false;
        if (($Handle = \bzopen($Temp->Filename, 'r')) !== false) {
            while (\strlen($Out) < $Max) {
                $Piece = \bzread($Handle, self::CHUNK);
                if (!\is_string($Piece)) {
                    $Failed = true;
                    break;
                }
                if ($Piece === '') {
                    break;
                }
                if (\strlen($Out) + \strlen($Piece) > $Max) {
                    $Piece = \substr($Piece, 0, $Max - \strlen($Out));
                    $this->Truncated = true;
                }
                $Out .= $Piece;
            }
            if (\strlen($Out) >= $Max && !$this->Truncated && \is_string($peek = \bzread($Handle, 1)) && $peek !== '') {
                $this->Truncated = true;
            }
            \bzclose($Handle);
        } else {
            $Failed = true;
        }
        \restore_error_handler();
        unset($Temp);
        if ($Failed && $Out === '') {
            return 2;
        }
        $this->Data = $Out;
        return 0;
    }

    /**
     * Decompresses BZ data (without needing the bz2 extension), up to the size limit.
     *
     * @return int 0 = Success. 2 = Failure.
     */
    private function decompressBzPure(): int
    {
        $Max = $this->effectiveMaxSize();
        $Started = \microtime(true);
        if ($this->TimeLeft <= 0.0) {
            $this->Truncated = true;
            return 2;
        }
        $Decoder = new Bzip2Decoder($Max, $Started + $this->TimeLeft);
        $Out = $Decoder->decode($this->Data);
        $this->TimeLeft -= \microtime(true) - $Started;

        /** Cut short (by a limit, or by damage), meaning that there might be more to scan than what we've got. */
        if ($Decoder->Truncated || ($Decoder->Corrupt && $Out !== '')) {
            $this->Truncated = true;
        }

        /** Nothing usable. */
        if ($Out === '') {
            return 2;
        }
        $this->Data = $Out;
        return 0;
    }

    /**
     * Works out how much of some LZF data can be decompressed without exceeding
     * a size limit, without decompressing it (LZF data doesn't say how large it
     * will be when decompressed, and a decompression bomb can't otherwise be
     * told apart from legitimate data).
     *
     * LZF data is a sequence of tokens: either a literal run (the control byte
     * is below 32, and says how many literal bytes follow it), or a back
     * reference (the top three bits of the control byte say how many bytes to
     * copy, a value of 7 meaning that another byte follows to add to it, and
     * the rest of the control byte, together with the byte that follows it, say
     * how far back to copy them from).
     *
     * @param string $Data The LZF data.
     * @param int $Max The maximum size that decompressing may produce.
     * @return int The number of bytes (from the start of the data) that can be
     *      decompressed, or -1 if the data isn't valid LZF data.
     */
    public static function lzfPrefixLength(string $Data, int $Max): int
    {
        $Len = \strlen($Data);
        $Position = 0;
        $Produced = 0;
        $Usable = 0;
        while ($Position < $Len) {
            $Control = \ord($Data[$Position]);
            if ($Control < 32) {
                $Step = $Control + 2;
                $Output = $Control + 1;
                if ($Position + $Step > $Len) {
                    return -1;
                }
            } else {
                $Copy = $Control >> 5;
                $Step = 2;
                if ($Copy === 7) {
                    $Step = 3;
                    if ($Position + 1 >= $Len) {
                        return -1;
                    }
                    $Copy += \ord($Data[$Position + 1]);
                }
                if ($Position + $Step > $Len) {
                    return -1;
                }
                $Distance = (($Control & 31) << 8) + \ord($Data[$Position + $Step - 1]) + 1;
                if ($Distance > $Produced) {
                    return -1;
                }
                $Output = $Copy + 2;
            }
            if ($Produced + $Output > $Max) {
                return $Usable;
            }
            $Produced += $Output;
            $Position += $Step;
            $Usable = $Position;
        }
        return $Usable;
    }
}
