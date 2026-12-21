use super::lexer::{Token, TokenKind, tokenize};

#[derive(Debug, Clone)]
pub(super) struct FuncDef {
    pub(super) name: String,
    pub(super) params: Vec<(String, Option<Expr>)>,
    pub(super) body: Vec<Stmt>,
}

#[derive(Debug, Clone)]
pub(super) enum Stmt {
    Def(FuncDef),
    If {
        branches: Vec<(Expr, Vec<Stmt>)>,
        else_body: Vec<Stmt>,
    },
    For {
        targets: Vec<String>,
        iter: Expr,
        body: Vec<Stmt>,
    },
    Return(Option<Expr>),
    Assign {
        name: String,
        value: Expr,
    },
    PlusAssign {
        name: String,
        value: Expr,
    },
    IndexAssign {
        target: String,
        index: Expr,
        value: Expr,
    },
    Expr(Expr),
    Pass,
    Break,
    Continue,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum LogicOp {
    And,
    Or,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    FloorDiv,
    Mod,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    In,
    NotIn,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum UnaryOp {
    Neg,
    Not,
}

#[derive(Debug, Clone)]
pub(super) enum Expr {
    None,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Var(String),
    List(Vec<Expr>),
    ListComp {
        elem: Box<Expr>,
        targets: Vec<String>,
        iter: Box<Expr>,
        cond: Option<Box<Expr>>,
    },
    Dict(Vec<(Expr, Expr)>),
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Logic {
        op: LogicOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Binary {
        op: BinOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Conditional {
        then_expr: Box<Expr>,
        cond: Box<Expr>,
        else_expr: Box<Expr>,
    },
    Attr {
        object: Box<Expr>,
        name: String,
    },
    Index {
        object: Box<Expr>,
        index: Box<Expr>,
    },
    Slice {
        object: Box<Expr>,
        start: Option<Box<Expr>>,
        end: Option<Box<Expr>>,
    },
    Call {
        callee: Box<Expr>,
        args: Vec<Expr>,
        kwargs: Vec<(String, Expr)>,
    },
}

pub(super) fn parse_program(source: &str) -> Result<Vec<Stmt>, String> {
    let tokens = tokenize(source)?;
    let mut parser = Parser { tokens, pos: 0 };
    parser.parse_module()
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> &TokenKind {
        self.tokens
            .get(self.pos)
            .map(|t| &t.kind)
            .unwrap_or(&TokenKind::Eof)
    }

    fn peek_next(&self) -> Option<&TokenKind> {
        self.tokens.get(self.pos + 1).map(|t| &t.kind)
    }

    fn line(&self) -> usize {
        self.tokens.get(self.pos).map(|t| t.line).unwrap_or(0)
    }

    fn advance(&mut self) -> TokenKind {
        let tok = self
            .tokens
            .get(self.pos)
            .map(|t| t.kind.clone())
            .unwrap_or(TokenKind::Eof);
        if self.pos < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn expect(&mut self, expected: TokenKind) -> Result<(), String> {
        let line = self.line();
        let got = self.advance();
        if got == expected {
            Ok(())
        } else {
            Err(format!("line {line}: expected {expected:?}, got {got:?}"))
        }
    }

    fn expect_ident(&mut self, role: &str) -> Result<String, String> {
        let line = self.line();
        match self.advance() {
            TokenKind::Ident(s) => Ok(s),
            other => Err(format!("line {line}: expected {role}, got {other:?}")),
        }
    }

    fn skip_newlines(&mut self) {
        while matches!(self.peek(), TokenKind::Newline) {
            self.advance();
        }
    }

    fn parse_module(&mut self) -> Result<Vec<Stmt>, String> {
        let mut stmts = Vec::new();
        self.skip_newlines();
        while !matches!(self.peek(), TokenKind::Eof) {
            stmts.push(self.parse_stmt()?);
            self.skip_newlines();
        }
        Ok(stmts)
    }

    fn parse_block(&mut self) -> Result<Vec<Stmt>, String> {
        self.expect(TokenKind::Colon)?;
        if !matches!(self.peek(), TokenKind::Newline) {
            let stmt = self.parse_simple_stmt()?;
            self.skip_newlines();
            return Ok(vec![stmt]);
        }
        self.skip_newlines();
        self.expect(TokenKind::Indent)?;
        let mut stmts = Vec::new();
        self.skip_newlines();
        while !matches!(self.peek(), TokenKind::Dedent | TokenKind::Eof) {
            stmts.push(self.parse_stmt()?);
            self.skip_newlines();
        }
        if matches!(self.peek(), TokenKind::Dedent) {
            self.advance();
        }
        Ok(stmts)
    }

    fn parse_stmt(&mut self) -> Result<Stmt, String> {
        match self.peek() {
            TokenKind::Def => self.parse_def(),
            TokenKind::If => self.parse_if(),
            TokenKind::For => self.parse_for(),
            _ => {
                let stmt = self.parse_simple_stmt()?;
                if matches!(self.peek(), TokenKind::Newline) {
                    self.advance();
                }
                Ok(stmt)
            }
        }
    }

    fn parse_def(&mut self) -> Result<Stmt, String> {
        self.expect(TokenKind::Def)?;
        let name = self.expect_ident("function name")?;
        self.expect(TokenKind::LParen)?;
        let mut params = Vec::new();
        while !matches!(self.peek(), TokenKind::RParen | TokenKind::Eof) {
            let pname = self.expect_ident("param name")?;
            let default = if matches!(self.peek(), TokenKind::Assign) {
                self.advance();
                Some(self.parse_expr()?)
            } else {
                None
            };
            params.push((pname, default));
            if matches!(self.peek(), TokenKind::Comma) {
                self.advance();
            } else {
                break;
            }
        }
        self.expect(TokenKind::RParen)?;
        let body = self.parse_block()?;
        Ok(Stmt::Def(FuncDef { name, params, body }))
    }

    fn parse_if(&mut self) -> Result<Stmt, String> {
        self.expect(TokenKind::If)?;
        let cond = self.parse_expr()?;
        let body = self.parse_block()?;
        let mut branches = vec![(cond, body)];
        self.skip_newlines();
        while matches!(self.peek(), TokenKind::Elif) {
            self.advance();
            let c = self.parse_expr()?;
            let b = self.parse_block()?;
            branches.push((c, b));
            self.skip_newlines();
        }
        let else_body = if matches!(self.peek(), TokenKind::Else) {
            self.advance();
            self.parse_block()?
        } else {
            Vec::new()
        };
        Ok(Stmt::If {
            branches,
            else_body,
        })
    }

    fn parse_for(&mut self) -> Result<Stmt, String> {
        self.expect(TokenKind::For)?;
        let targets = self.parse_for_targets()?;
        self.expect(TokenKind::In)?;
        let iter = self.parse_expr()?;
        let body = self.parse_block()?;
        Ok(Stmt::For {
            targets,
            iter,
            body,
        })
    }

    fn parse_for_targets(&mut self) -> Result<Vec<String>, String> {
        let mut targets = Vec::new();
        loop {
            targets.push(self.expect_ident("loop variable")?);
            if matches!(self.peek(), TokenKind::Comma) {
                self.advance();
            } else {
                break;
            }
        }
        Ok(targets)
    }

    fn parse_simple_stmt(&mut self) -> Result<Stmt, String> {
        match self.peek() {
            TokenKind::Pass => {
                self.advance();
                Ok(Stmt::Pass)
            }
            TokenKind::Break => {
                self.advance();
                Ok(Stmt::Break)
            }
            TokenKind::Continue => {
                self.advance();
                Ok(Stmt::Continue)
            }
            TokenKind::Return => {
                self.advance();
                if matches!(
                    self.peek(),
                    TokenKind::Newline | TokenKind::Dedent | TokenKind::Eof
                ) {
                    Ok(Stmt::Return(None))
                } else {
                    Ok(Stmt::Return(Some(self.parse_expr()?)))
                }
            }
            _ => {
                let expr = self.parse_expr()?;
                match self.peek() {
                    TokenKind::Assign => {
                        self.advance();
                        let value = self.parse_expr()?;
                        match expr {
                            Expr::Var(name) => Ok(Stmt::Assign { name, value }),
                            Expr::Index { object, index } => match *object {
                                Expr::Var(target) => Ok(Stmt::IndexAssign {
                                    target,
                                    index: *index,
                                    value,
                                }),
                                _ => Err(format!(
                                    "line {}: unsupported indexed assignment target",
                                    self.line()
                                )),
                            },
                            _ => Err(format!("line {}: invalid assignment target", self.line())),
                        }
                    }
                    TokenKind::PlusAssign => {
                        self.advance();
                        let value = self.parse_expr()?;
                        match expr {
                            Expr::Var(name) => Ok(Stmt::PlusAssign { name, value }),
                            _ => Err(format!("line {}: invalid += target", self.line())),
                        }
                    }
                    _ => Ok(Stmt::Expr(expr)),
                }
            }
        }
    }

    fn parse_expr(&mut self) -> Result<Expr, String> {
        let expr = self.parse_or()?;
        if matches!(self.peek(), TokenKind::If) {
            self.advance();
            let cond = self.parse_or()?;
            self.expect(TokenKind::Else)?;
            let else_expr = self.parse_expr()?;
            Ok(Expr::Conditional {
                then_expr: Box::new(expr),
                cond: Box::new(cond),
                else_expr: Box::new(else_expr),
            })
        } else {
            Ok(expr)
        }
    }

    fn parse_or(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_and()?;
        while matches!(self.peek(), TokenKind::Or) {
            self.advance();
            let right = self.parse_and()?;
            left = Expr::Logic {
                op: LogicOp::Or,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_not()?;
        while matches!(self.peek(), TokenKind::And) {
            self.advance();
            let right = self.parse_not()?;
            left = Expr::Logic {
                op: LogicOp::And,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> Result<Expr, String> {
        if matches!(self.peek(), TokenKind::Not) {
            self.advance();
            Ok(Expr::Unary {
                op: UnaryOp::Not,
                expr: Box::new(self.parse_not()?),
            })
        } else {
            self.parse_comparison()
        }
    }

    fn parse_comparison(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_additive()?;
        loop {
            let op = match self.peek() {
                TokenKind::Eq => BinOp::Eq,
                TokenKind::Ne => BinOp::Ne,
                TokenKind::Lt => BinOp::Lt,
                TokenKind::Le => BinOp::Le,
                TokenKind::Gt => BinOp::Gt,
                TokenKind::Ge => BinOp::Ge,
                TokenKind::In => BinOp::In,
                TokenKind::Not if self.peek_next() == Some(&TokenKind::In) => {
                    self.advance();
                    BinOp::NotIn
                }
                _ => break,
            };
            self.advance();
            let right = self.parse_additive()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_additive(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_multiplicative()?;
        loop {
            let op = match self.peek() {
                TokenKind::Plus => BinOp::Add,
                TokenKind::Minus => BinOp::Sub,
                _ => break,
            };
            self.advance();
            let right = self.parse_multiplicative()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_multiplicative(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_unary()?;
        loop {
            let op = match self.peek() {
                TokenKind::Star => BinOp::Mul,
                TokenKind::Slash => BinOp::Div,
                TokenKind::SlashSlash => BinOp::FloorDiv,
                TokenKind::Percent => BinOp::Mod,
                _ => break,
            };
            self.advance();
            let right = self.parse_unary()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr, String> {
        match self.peek() {
            TokenKind::Minus => {
                self.advance();
                Ok(Expr::Unary {
                    op: UnaryOp::Neg,
                    expr: Box::new(self.parse_unary()?),
                })
            }
            TokenKind::Plus => {
                self.advance();
                self.parse_unary()
            }
            _ => self.parse_postfix(),
        }
    }

    fn parse_slice_end(&mut self) -> Result<Option<Box<Expr>>, String> {
        let end = if matches!(self.peek(), TokenKind::RBracket) {
            None
        } else {
            Some(Box::new(self.parse_expr()?))
        };
        self.expect(TokenKind::RBracket)?;
        Ok(end)
    }

    fn parse_postfix(&mut self) -> Result<Expr, String> {
        let mut expr = self.parse_primary()?;
        loop {
            match self.peek() {
                TokenKind::Dot => {
                    self.advance();
                    let name = self.expect_ident("attribute name")?;
                    expr = Expr::Attr {
                        object: Box::new(expr),
                        name,
                    };
                }
                TokenKind::LBracket => {
                    self.advance();
                    if matches!(self.peek(), TokenKind::Colon) {
                        self.advance();
                        let end = self.parse_slice_end()?;
                        expr = Expr::Slice {
                            object: Box::new(expr),
                            start: None,
                            end,
                        };
                    } else {
                        let first = self.parse_expr()?;
                        if matches!(self.peek(), TokenKind::Colon) {
                            self.advance();
                            let end = self.parse_slice_end()?;
                            expr = Expr::Slice {
                                object: Box::new(expr),
                                start: Some(Box::new(first)),
                                end,
                            };
                        } else {
                            self.expect(TokenKind::RBracket)?;
                            expr = Expr::Index {
                                object: Box::new(expr),
                                index: Box::new(first),
                            };
                        }
                    }
                }
                TokenKind::LParen => {
                    self.advance();
                    let mut args = Vec::new();
                    let mut kwargs = Vec::new();
                    while !matches!(self.peek(), TokenKind::RParen | TokenKind::Eof) {
                        if let TokenKind::Ident(kw) = self.peek().clone()
                            && self.peek_next() == Some(&TokenKind::Assign)
                        {
                            self.advance();
                            self.advance();
                            kwargs.push((kw, self.parse_expr()?));
                        } else {
                            args.push(self.parse_expr()?);
                        }
                        if matches!(self.peek(), TokenKind::Comma) {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                    self.expect(TokenKind::RParen)?;
                    expr = Expr::Call {
                        callee: Box::new(expr),
                        args,
                        kwargs,
                    };
                }
                _ => break,
            }
        }
        Ok(expr)
    }

    fn parse_comma_tail(&mut self, first: Expr, closing: TokenKind) -> Result<Vec<Expr>, String> {
        let mut items = vec![first];
        while matches!(self.peek(), TokenKind::Comma) {
            self.advance();
            if *self.peek() == closing {
                break;
            }
            items.push(self.parse_expr()?);
        }
        self.expect(closing)?;
        Ok(items)
    }

    fn parse_primary(&mut self) -> Result<Expr, String> {
        let line = self.line();
        match self.advance() {
            TokenKind::None => Ok(Expr::None),
            TokenKind::True => Ok(Expr::Bool(true)),
            TokenKind::False => Ok(Expr::Bool(false)),
            TokenKind::Int(i) => Ok(Expr::Int(i)),
            TokenKind::Float(f) => Ok(Expr::Float(f)),
            TokenKind::Str(s) => Ok(Expr::Str(s)),
            TokenKind::Ident(s) => Ok(Expr::Var(s)),
            TokenKind::LParen => {
                if matches!(self.peek(), TokenKind::RParen) {
                    self.advance();
                    return Ok(Expr::List(Vec::new()));
                }
                let first = self.parse_expr()?;
                if matches!(self.peek(), TokenKind::Comma) {
                    Ok(Expr::List(self.parse_comma_tail(first, TokenKind::RParen)?))
                } else {
                    self.expect(TokenKind::RParen)?;
                    Ok(first)
                }
            }
            TokenKind::LBracket => {
                if matches!(self.peek(), TokenKind::RBracket) {
                    self.advance();
                    return Ok(Expr::List(Vec::new()));
                }
                let first = self.parse_expr()?;
                if matches!(self.peek(), TokenKind::For) {
                    self.advance();
                    let targets = self.parse_for_targets()?;
                    self.expect(TokenKind::In)?;
                    let iter = self.parse_or()?;
                    let cond = if matches!(self.peek(), TokenKind::If) {
                        self.advance();
                        Some(Box::new(self.parse_expr()?))
                    } else {
                        None
                    };
                    self.expect(TokenKind::RBracket)?;
                    Ok(Expr::ListComp {
                        elem: Box::new(first),
                        targets,
                        iter: Box::new(iter),
                        cond,
                    })
                } else {
                    Ok(Expr::List(
                        self.parse_comma_tail(first, TokenKind::RBracket)?,
                    ))
                }
            }
            TokenKind::LBrace => {
                let mut pairs = Vec::new();
                while !matches!(self.peek(), TokenKind::RBrace | TokenKind::Eof) {
                    let k = self.parse_expr()?;
                    self.expect(TokenKind::Colon)?;
                    let v = self.parse_expr()?;
                    pairs.push((k, v));
                    if matches!(self.peek(), TokenKind::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
                self.expect(TokenKind::RBrace)?;
                Ok(Expr::Dict(pairs))
            }
            other => Err(format!("line {line}: unexpected token {other:?}")),
        }
    }
}
