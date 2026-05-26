const express = require('express');
const axios = require('axios');
const cheerio = require('cheerio');
const cors = require('cors');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

// Domain allowlist for SSRF mitigation. Set ALLOW_ANY_URL=true to bypass (for self-hosted deployments).
const ALLOWED_DOMAINS = ['digialm.com', 'tcsion.com'];
const ALLOW_ANY_URL = process.env.ALLOW_ANY_URL === 'true';

app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname)));

/**
 * Escapes HTML special characters to prevent XSS when interpolating
 * untrusted values into HTML strings.
 */
function escapeHtml(str) {
  if (typeof str !== 'string') return '';
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Validates that the provided URL is from an allowed domain.
 * Returns null if valid, or an error message string if invalid.
 */
function validateUrl(urlStr) {
  if (ALLOW_ANY_URL) return null;

  let parsed;
  try {
    parsed = new URL(urlStr);
  } catch (e) {
    return 'Invalid URL format';
  }

  // Block non-HTTP(S) protocols
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return 'Only HTTP and HTTPS URLs are supported';
  }

  // Block private/internal IP ranges
  const hostname = parsed.hostname;
  if (
    hostname === 'localhost' ||
    hostname === '127.0.0.1' ||
    hostname === '::1' ||
    hostname.startsWith('10.') ||
    hostname.startsWith('192.168.') ||
    hostname.startsWith('172.') ||
    hostname === '169.254.169.254' ||
    hostname.endsWith('.internal') ||
    hostname.endsWith('.local')
  ) {
    return 'Internal/private URLs are not allowed';
  }

  // Check against domain allowlist
  const domainAllowed = ALLOWED_DOMAINS.some(domain => {
    return hostname === domain || hostname.endsWith('.' + domain);
  });

  if (!domainAllowed) {
    return 'URL must be from a supported exam portal (digialm.com, tcsion.com). Set ALLOW_ANY_URL=true to bypass this check for self-hosted deployments.';
  }

  return null;
}

app.post('/api/answer-key-analyzer', async (req, res) => {
  // interMarks, category, and paper_lang are collected by the frontend but unused here;
  // they are placeholders for future rank estimation logic.
  const { url, paper_lang, category, category_2, rrb_branch, rrb_zone } = req.body;

  if (!url) {
    return res.status(400).json({ error: "URL is required" });
  }

  const urlError = validateUrl(url);
  if (urlError) {
    return res.status(400).json({ error: urlError });
  }

  let html;
  try {
    const response = await axios.get(url, {
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
      },
      timeout: 30000
    });
    html = response.data;
  } catch (err) {
    return res.status(502).json({ error: "Could not fetch the response sheet from the provided URL" });
  }

  try {
    const result = parseResponseSheet(html);
    return res.json(result);
  } catch (err) {
    return res.status(422).json({ error: "Could not parse the response sheet. The format may not be supported." });
  }
});

function parseResponseSheet(html) {
  const $ = cheerio.load(html);

  // Extract candidate information
  const candidateInfo = extractCandidateInfo($);
  const candidateData = buildCandidateTable(candidateInfo);
  const candKey = candidateInfo['Roll Number'] || candidateInfo['Application Number'] || candidateInfo['Registration Number'] || '';

  // Extract question data
  const questions = extractQuestions($);

  // If no questions were found, the HTML is likely not a valid response sheet
  if (questions.length === 0) {
    throw new Error('No questions found in the response sheet');
  }

  // Section ranges are specific to EAPCET 2026 format.
  // Update these if the exam structure changes in future years.
  const sections = [
    { name: 'Mathematics', start: 1, end: 80 },
    { name: 'Physics', start: 81, end: 120 },
    { name: 'Chemistry', start: 121, end: 160 }
  ];

  let totalAttempted = 0;
  let totalUnattempted = 0;
  let totalCorrect = 0;
  let totalIncorrect = 0;

  const sectionWiseResults = sections.map(section => {
    const sectionQuestions = questions.filter(q => {
      const qNum = parseInt(q.questionNumber, 10);
      return qNum >= section.start && qNum <= section.end;
    });

    let correct = 0;
    let incorrect = 0;
    let unattempted = 0;
    const incorrectQuestions = [];

    sectionQuestions.forEach(q => {
      if (q.status === 'unattempted') {
        unattempted++;
      } else if (q.status === 'correct') {
        correct++;
      } else {
        incorrect++;
        incorrectQuestions.push(q.questionNumber);
      }
    });

    const attempted = correct + incorrect;
    totalAttempted += attempted;
    totalUnattempted += unattempted;
    totalCorrect += correct;
    totalIncorrect += incorrect;

    return {
      sectionName: section.name,
      correct,
      incorrect,
      unattempted,
      attempted,
      totalScore: correct,
      incorrectQuestions
    };
  });

  const totalScore = totalCorrect;
  const totalQuestions = 160;

  return {
    exam_data: null,
    candidate_data: candidateData,
    cand_key: candKey,
    total_questions: totalQuestions,
    total_attempted: totalAttempted,
    total_unattempted: totalUnattempted,
    correct_answers: totalCorrect,
    incorrect_answers: totalIncorrect,
    total_score: totalScore,
    section_wise_results: sectionWiseResults
  };
}

function extractCandidateInfo($) {
  const info = {};

  // Strategy 1: Look for table rows with label-value pairs in candidate info section
  $('table').each((i, table) => {
    $(table).find('tr').each((j, row) => {
      const cells = $(row).find('td, th');
      if (cells.length >= 2) {
        for (let k = 0; k < cells.length - 1; k += 2) {
          const label = $(cells[k]).text().trim().replace(/[:\s]+$/, '').trim();
          const value = $(cells[k + 1]).text().trim();
          if (label && value && isInfoLabel(label)) {
            info[normalizeLabel(label)] = value;
          }
        }
      }
    });
  });

  // Strategy 2: Look for specific patterns in text
  const bodyText = $('body').text();
  const patterns = [
    { key: 'Candidate Name', regex: /Candidate\s*Name\s*[:\-]\s*([^\n\r]+)/i },
    { key: 'Roll Number', regex: /Roll\s*(?:No|Number)\s*[:\-]\s*([^\n\r]+)/i },
    { key: 'Application Number', regex: /Application\s*(?:No|Number)\s*[:\-]\s*([^\n\r]+)/i },
    { key: 'Registration Number', regex: /Registration\s*(?:No|Number)\s*[:\-]\s*([^\n\r]+)/i },
    { key: 'Test Date', regex: /(?:Test|Exam)\s*Date\s*[:\-]\s*([^\n\r]+)/i },
    { key: 'Test Time', regex: /(?:Test|Exam)\s*Time\s*[:\-]\s*([^\n\r]+)/i },
    { key: 'Subject', regex: /Subject\s*[:\-]\s*([^\n\r]+)/i }
  ];

  patterns.forEach(({ key, regex }) => {
    if (!info[key]) {
      const match = bodyText.match(regex);
      if (match) {
        info[key] = match[1].trim();
      }
    }
  });

  return info;
}

function isInfoLabel(label) {
  const infoLabels = [
    'candidate name', 'name', 'roll no', 'roll number', 'application no',
    'application number', 'registration no', 'registration number',
    'test date', 'exam date', 'test time', 'exam time', 'subject',
    'test name', 'exam name', 'center', 'centre', 'venue', 'seat no',
    'seat number', 'gender', 'category', 'dob', 'date of birth'
  ];
  return infoLabels.some(l => label.toLowerCase().includes(l));
}

function normalizeLabel(label) {
  const normalized = label.replace(/\s+/g, ' ').trim();
  if (/roll\s*no/i.test(normalized)) return 'Roll Number';
  if (/application\s*no/i.test(normalized)) return 'Application Number';
  if (/registration\s*no/i.test(normalized)) return 'Registration Number';
  if (/candidate\s*name|^name$/i.test(normalized)) return 'Candidate Name';
  if (/test\s*date|exam\s*date/i.test(normalized)) return 'Test Date';
  if (/test\s*time|exam\s*time/i.test(normalized)) return 'Test Time';
  if (/test\s*name|exam\s*name/i.test(normalized)) return 'Test Name';
  return normalized;
}

function buildCandidateTable(info) {
  if (Object.keys(info).length === 0) {
    return '<table class="table table-bordered"><tr><td>No candidate information found</td></tr></table>';
  }

  let html = '<table class="table table-bordered table-striped">';
  html += '<thead><tr><th>Field</th><th>Value</th></tr></thead><tbody>';
  for (const [key, value] of Object.entries(info)) {
    html += `<tr><td><strong>${escapeHtml(key)}</strong></td><td>${escapeHtml(value)}</td></tr>`;
  }
  html += '</tbody></table>';
  return html;
}

function extractQuestions($) {
  const questions = [];

  // Find the main question table - look for tables with question data
  const tables = $('table');
  let questionTable = null;

  tables.each((i, table) => {
    const headerRow = $(table).find('tr').first();
    const headerText = headerRow.text().toLowerCase();
    if (headerText.includes('question') || headerText.includes('chosen option') || headerText.includes('status')) {
      questionTable = table;
      return false;
    }
  });

  if (!questionTable) {
    // Fallback: find the largest table
    let maxRows = 0;
    tables.each((i, table) => {
      const rowCount = $(table).find('tr').length;
      if (rowCount > maxRows) {
        maxRows = rowCount;
        questionTable = table;
      }
    });
  }

  if (!questionTable) {
    return questions;
  }

  const rows = $(questionTable).find('tr');
  let headers = [];
  let headerMap = {};
  let currentSection = 'General';

  rows.each((i, row) => {
    const cells = $(row).find('td, th');

    // Check if this is a header row
    if (i === 0 || cells.length > 3 && $(cells[0]).find('th').length > 0) {
      const cellTexts = [];
      cells.each((j, cell) => {
        cellTexts.push($(cell).text().trim().toLowerCase());
      });

      if (cellTexts.some(t => t.includes('question') || t.includes('q.no'))) {
        headers = cellTexts;
        headerMap = buildHeaderMap(headers);
        return;
      }
    }

    // Check if this is a section header row (single cell spanning multiple columns)
    if (cells.length === 1 || (cells.length <= 2 && $(cells[0]).attr('colspan'))) {
      const text = $(cells[0]).text().trim();
      if (text && !text.match(/^\d/) && text.length < 50) {
        if (/math|physics|chemistry|botany|zoology/i.test(text)) {
          currentSection = text;
        }
      }
      return;
    }

    // Parse question row
    if (cells.length >= 4 && headers.length > 0) {
      const questionData = parseQuestionRow($, cells, headerMap);
      if (questionData) {
        if (!questionData.section) {
          questionData.section = currentSection;
        }
        questions.push(questionData);
      }
    } else if (cells.length >= 4) {
      // Try parsing without header map
      const questionData = parseQuestionRowFallback($, cells);
      if (questionData) {
        if (!questionData.section) {
          questionData.section = currentSection;
        }
        questions.push(questionData);
      }
    }
  });

  return questions;
}

function buildHeaderMap(headers) {
  const map = {};
  headers.forEach((h, i) => {
    if (/question\s*(no|number|#)|q\.?\s*no/i.test(h)) map.questionNumber = i;
    if (/question\s*type/i.test(h)) map.questionType = i;
    if (/question\s*id/i.test(h)) map.questionId = i;
    if (/chosen\s*option|candidate.?s?\s*answer/i.test(h)) map.chosenOption = i;
    if (/correct\s*(answer|option)/i.test(h)) map.correctAnswer = i;
    if (/status/i.test(h)) map.status = i;
    if (/section|subject/i.test(h)) map.section = i;
    if (/option\s*1/i.test(h)) map.option1 = i;
    if (/option\s*2/i.test(h)) map.option2 = i;
    if (/option\s*3/i.test(h)) map.option3 = i;
    if (/option\s*4/i.test(h)) map.option4 = i;
  });
  return map;
}

function parseQuestionRow($, cells, headerMap) {
  const qNumIdx = headerMap.questionNumber !== undefined ? headerMap.questionNumber : 0;
  const qNumText = $(cells[qNumIdx]).text().trim();
  const qNum = qNumText.replace(/[^0-9]/g, '');

  if (!qNum || isNaN(parseInt(qNum, 10))) {
    return null;
  }

  let status = 'unattempted';
  let chosenOption = '';
  let correctAnswer = '';
  let section = '';

  if (headerMap.chosenOption !== undefined) {
    chosenOption = $(cells[headerMap.chosenOption]).text().trim();
  }

  if (headerMap.correctAnswer !== undefined) {
    correctAnswer = $(cells[headerMap.correctAnswer]).text().trim();
  }

  if (headerMap.status !== undefined) {
    const statusText = $(cells[headerMap.status]).text().trim().toLowerCase();
    if (statusText.includes('correct') && !statusText.includes('incorrect')) {
      status = 'correct';
    } else if (statusText.includes('wrong') || statusText.includes('incorrect')) {
      status = 'incorrect';
    } else if (statusText.includes('not attempted') || statusText.includes('not answered') || statusText.includes('unattempted')) {
      status = 'unattempted';
    } else if (statusText.includes('answered')) {
      // If just "answered", determine from chosen vs correct
      if (chosenOption && correctAnswer) {
        status = chosenOption === correctAnswer ? 'correct' : 'incorrect';
      }
    }
  } else if (chosenOption && correctAnswer) {
    // Determine status from comparison
    if (isUnattempted(chosenOption)) {
      status = 'unattempted';
    } else {
      status = chosenOption === correctAnswer ? 'correct' : 'incorrect';
    }
  } else if (chosenOption) {
    if (isUnattempted(chosenOption)) {
      status = 'unattempted';
    } else {
      status = 'attempted'; // Can't determine correctness
    }
  }

  if (headerMap.section !== undefined) {
    section = $(cells[headerMap.section]).text().trim();
  }

  return {
    questionNumber: qNum,
    chosenOption,
    correctAnswer,
    status,
    section
  };
}

function parseQuestionRowFallback($, cells) {
  const firstCell = $(cells[0]).text().trim();
  const qNum = firstCell.replace(/[^0-9]/g, '');

  if (!qNum || isNaN(parseInt(qNum, 10))) {
    return null;
  }

  // Assume last column or second-to-last is status
  const lastCellText = $(cells[cells.length - 1]).text().trim().toLowerCase();
  let status = 'unattempted';

  if (lastCellText.includes('correct') && !lastCellText.includes('incorrect')) {
    status = 'correct';
  } else if (lastCellText.includes('wrong') || lastCellText.includes('incorrect')) {
    status = 'incorrect';
  } else if (lastCellText.includes('not attempted') || lastCellText.includes('not answered')) {
    status = 'unattempted';
  }

  // Try to find chosen option (usually a few cells before status)
  let chosenOption = '';
  if (cells.length > 2) {
    chosenOption = $(cells[cells.length - 2]).text().trim();
    if (isUnattempted(chosenOption) && status === 'unattempted') {
      // confirmed
    }
  }

  return {
    questionNumber: qNum,
    chosenOption,
    correctAnswer: '',
    status,
    section: ''
  };
}

function isUnattempted(value) {
  if (!value) return true;
  const v = value.trim().toLowerCase();
  return v === '' || v === '--' || v === '-' || v === 'not attempted' || v === 'not answered' || v === 'na' || v === 'n/a';
}

app.listen(PORT, () => {
  console.log(`EAPCET Score Card Calculator server running on port ${PORT}`);
});
